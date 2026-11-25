"""
对外公共 API：BeeSIMClient —— 供其它程序调用的高层异步客户端。

为什么需要这一层
----------------
beesim.py 是 CLI 入口，内部模块（beesim_transport / beesim_euicc 等）暴露的是
协议级对象。其它程序直接依赖这些对象会绑死内部结构；本模块提供稳定、语义化、
只返回普通 Python 数据的接口，并把生命周期管理集中到一处。

设计约定（维护者 / AI 请先读）
------------------------------
* 单一入口：`from beesim_api import connect_card, BeeSIMClient`。
* 全部方法为 async（底层 bleak 是异步）。不提供同步包装，避免隐藏事件循环。
* 返回值只用 dict / list / str / bool / bytes，不暴露 Euicc、BeeSim、BleakClient。
* 生命周期：推荐 `async with await connect_card() as card:`，退出自动断开 BLE；
  也可 `await card.close()`。断开/超时后必须重新 connect_card()，旧对象不可复用。
* 与 CLI / TUI 完全解耦：本模块不 import textual、不解析 argv、不写 stdout。
* 所有「改变卡片状态」的方法都在 docstring 里标注危险等级，调用方自行确认，
  本模块不会弹窗或二次询问。

典型用法
--------
    import asyncio
    from beesim_api import connect_card

    async def main():
        async with await connect_card() as card:          # 自动扫描 BeeSIM* 设备
            print(await card.eid())                       # EID（32 位十进制）
            for p in await card.profiles():               # 配置列表
                print(p["iccid"], p["profileState"], p.get("profileNickname"))
            print(await card.info_explained("zh"))        # EUICCInfo2 中文解读

    asyncio.run(main())

    # 指定地址、调整通信参数、自定义 RSP 网关：
    # card = await connect_card("12:34:AB:CD:18:22", timeout=45, store_max_lc=120)

分层依赖（本模块位于最上层）
----------------------------
    beesim_tlv        字节 / BER-TLV
      ^ beesim_protocol     常量与协议解析
      ^ beesim_transport    BLE 帧与连接、RSSI
      ^ beesim_euicc        APDU 会话与 ES10 命令
      ^ beesim_download     SGP.22 下载流程
      ^ beesim_web          官方 Web 2.3.6 HTTP API
      ^ beesim_api          本模块（对外）

异常模型
--------
底层可能抛 RuntimeError / ValueError / ConnectionError / TimeoutError / OSError。
常见原因：卡片未在广播、BLE 链路断开或超时、APDU 被卡拒绝、SM-DP+ 拒绝激活码。
APDU 超时后传输层会标记会话失效，必须重新连接（见 beesim_transport 注释）。
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Callable, Optional, Tuple

from beesim_download import download_profile
from beesim_protocol import (
    capacity_data, describe_capacity, describe_euicc_info,
    parse_activation_code, parse_firmware_text, validate_firmware_progress,
)
from beesim_transport import connect, read_rssi
from beesim_tlv import b2h, h2b
from beesim_web import DirectRSP, WebAPI

__all__ = ["BeeSIMClient", "connect_card"]

# 静默日志回调：下载/刷固件默认不向 stdout 打进度，调用方可传自己的 log。
_QUIET: Callable[[str], None] = lambda _message: None


async def connect_card(
    address: Optional[str] = None,
    *,
    debug: bool = False,
    timeout: float = 30.0,
    store_max_lc: int = 120,
    channel: int = 1,
    delay_over_counter: int = 6,
    gateway: Optional[Any] = None,
) -> "BeeSIMClient":
    """连接 BeeSIM 卡并返回一个高层客户端。

    参数
    ----
    address
        BLE MAC/UUID。None 表示按名称前缀 ``BeeSIM`` 扫描 15 秒；提供地址时先用
        ``min(timeout, 10)`` 秒解析成扫描到的 BLEDevice 对象再连接（避免 Windows
        裸地址 GATT 发现挂起），未找到则快速失败。
    debug
        True 时把全部 APDU 往来打印到 stderr（排查协议问题用）。
    timeout
        等待单条 APDU 响应的秒数（Web 2.3.6 默认 30）。超时后必须重连。
    store_max_lc
        单条 STORE DATA 的数据字节数，1..255，默认 120。
    channel
        ISO 7816-4 逻辑通道 1..3，默认 1。
    delay_over_counter
        连续多少条 APDU 后暂停 1.2 秒，默认 6，范围 0..1000；0 关闭节流。
    gateway
        可选 ES9+ 网关对象（需实现 async execute(action, smdp, protocol, fields)）。
        None 时默认使用 DirectRSP（本机网络直连 SM-DP+）；传 beesim_web.WebAPI()
        可改用官方代理（这是相对官方网页默认行为的**有意差异**）。

    返回
    ----
    BeeSIMClient，已连接。调用方负责 ``await close()`` 或用 async with。

    说明
    ----
    本函数只建立 BLE 会话，不会读取 EID/配置，也不会改动卡片状态。
    """
    if (not 0 < timeout <= 300 or not 1 <= store_max_lc <= 255
            or not 1 <= channel <= 3 or not 0 <= delay_over_counter <= 1000):
        raise ValueError("Invalid communication settings")
    ble_client, sim, euicc = await connect(
        address,
        debug=debug,
        timeout=timeout,
        store_max_lc=store_max_lc,
        channel=channel,
        delay_over_counter=delay_over_counter,
    )
    # 共享一个网关实例（而非每次调用各自新建），以便复用 token / base_url。
    return BeeSIMClient(ble_client, sim, euicc, gateway=gateway if gateway is not None else DirectRSP())


class BeeSIMClient:
    """一张已连接 BeeSIM eUICC 卡的高层异步门面。

    不要直接实例化，使用 :func:`connect_card` 或 ``await BeeSIMClient.connect()``。
    内部持有 (BleakClient, BeeSim, Euicc)，但对调用方只暴露语义化方法。
    非线程安全：同一客户端的 BLE 命令已由传输层串行化，跨线程共享仍不推荐。
    """

    def __init__(self, ble_client: Any, sim: Any, euicc: Any, *, gateway: Optional[Any] = None) -> None:
        """内部构造器；参数含义见 connect_card。外部请使用工厂函数。"""
        self._ble = ble_client
        self._sim = sim
        self._euicc = euicc
        self._gateway = gateway
        self._closed = False
        # 仅在一次断开进行期间非 None：(完成事件, 本次尝试的结果)。并发调用方在入口处
        # 取局部引用，因此终态属于"每一次尝试"而不是实例共享状态。
        self._closing: Optional[Tuple[asyncio.Event, dict[str, Optional[BaseException]]]] = None

    @classmethod
    async def connect(cls, address: Optional[str] = None, **kwargs: Any) -> "BeeSIMClient":
        """等价于 :func:`connect_card`，便于写成 ``await BeeSIMClient.connect()``。"""
        return await connect_card(address, **kwargs)

    # --- 生命周期 -----------------------------------------------------------
    def _ensure_open(self) -> None:
        if self.closed:   # 含传输层超时/断连失效，而非仅显式 close()
            raise RuntimeError("BeeSIM client is closed; call connect_card() again")

    @property
    def closed(self) -> bool:
        """连接是否已关闭：显式 close()，或底层 BLE 超时/断连使会话失效。

        ⚠ 不是终态：close() 先置位再断开，断开失败/取消会回退为 False 以允许重试，
        因此在一次失败的清理前后会 True → False 回跳。需要确认已释放请以
        ``await close()`` 正常返回为准，不要轮询本属性。
        """
        if self._closed:
            return True
        transport = getattr(self._euicc, "t", None)
        return bool(getattr(transport, "closed", False))

    @property
    def address(self) -> str:
        """当前连接的 BLE 地址。"""
        return str(getattr(self._ble, "address", ""))

    @property
    def protocol(self) -> str:
        """当前协商出的 GSMA RSP 协议版本字符串（如 gsma/rsp/v2.2.2，与官方网页一致）。"""
        return str(self._sim.protocol)

    async def close(self) -> None:
        """断开 BLE 连接。重复/并发调用安全（只断开一次）；断开后不可再复用本对象。

        先置 ``_closed`` 再断开，避免并发调用重复清理。断开进行期间到达的并发
        调用方会**等待它们所加入的那一次断开，并共享那一次尝试的终态**：成功则一起
        返回，失败或被取消则收到同一个异常——不会出现「后来者已按成功返回，发起方
        却失败」的情况。终态绑定在每次尝试上（入口处取局部引用），之后别的调用方
        开启新的重试不会改写本调用方看到的结果。
        断开失败（含取消）会抛出异常并回退 ``_closed=False``，任何调用方可重试
        （避免物理连接残留却报告已关闭）。某个等待方自身被取消只影响它自己，
        不会中止正在进行的断开。
        ⚠ 不可重入：同一 task 若在 ``disconnect()`` 内部再次调用 ``close()``，会等待一个
        只有自己才能唤醒的事件而挂起（bleak 的 disconnect 不会回调本对象，正常不会发生）。
        ``async with`` 仅在代码块**有业务异常**时抑制清理失败（不掩盖原异常）；
        正常退出时的清理失败会向调用方抛出。
        """
        if self._closing is not None:
            # 已有一次断开在进行：共享"这一次尝试"的终态。事件与结果在此取局部引用，
            # 之后即使有调用方开启新的重试，也改写不了本调用方读到的结果。
            done, joined = self._closing
            await done.wait()         # Event.wait() 被取消只结束本次等待
            if joined["error"] is not None:
                raise joined["error"]
            return
        if self._closed:
            return
        self._closed = True
        done = asyncio.Event()
        outcome: dict[str, Optional[BaseException]] = {"error": None}
        self._closing = (done, outcome)
        try:
            await self._ble.disconnect()
        except BaseException as exc:
            self._closed = False   # 失败/取消都回退，允许重试
            outcome["error"] = exc
            raise
        finally:
            done.set()              # 唤醒加入了本次尝试的调用方
            self._closing = None

    async def __aenter__(self) -> "BeeSIMClient":
        self._ensure_open()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        try:
            await self.close()
        except Exception:
            if exc_type is None:   # 正常退出：清理失败应让调用方感知
                raise
            # 有业务异常：抑制清理失败，避免掩盖代码块内的原始异常
        # 刻意只捕 Exception：清理期间若发生取消（CancelledError / KeyboardInterrupt），
        # 按 asyncio 惯例取消必须继续向外传播，即使它取代了代码块内的业务异常。

    # --- 只读查询 -----------------------------------------------------------
    async def eid(self) -> str:
        """读取 EID（eUICC 硬件唯一标识，32 位十进制字符串）。"""
        self._ensure_open()
        return str(await self._sim.get_eid())

    async def profiles(self, selector: Optional[str] = None) -> list[dict]:
        """读取配置列表。

        selector 为 None 时读取全部字段；传入十六进制标签列表（如
        ``"5C075A9F7090919295"``）或 ISD-P AID 时按卡片支持的方式过滤。
        返回 dict 列表，常见键：iccid / isdpAid / profileState(ON|OFF) /
        profileNickname / serviceProviderName / profileName / profileClass。
        """
        self._ensure_open()
        return list(await self._sim.get_profiles(selector))

    async def euicc_info1(self) -> dict:
        """读取 EUICCInfo1（svn 与 CI 公钥列表，含 raw 十六进制）。"""
        self._ensure_open()
        return dict(await self._sim.get_euicc_info1())

    async def euicc_info2(self) -> dict:
        """读取 EUICCInfo2（固件版本、卡资源、能力位图等，含 raw）。"""
        self._ensure_open()
        return dict(await self._sim.get_euicc_info2())

    async def info(self) -> dict:
        """``euicc_info2()`` 的别名，仅返回 EUICCInfo2（TUI 的 ``i`` 弹窗即此数据）。

        注意 CLI 的 ``info`` 命令还会打印 EID 与 EUICCInfo1；如需等价输出，请另行
        调用 ``eid()`` 与 ``euicc_info1()``。
        """
        return await self.euicc_info2()

    async def info_explained(self, language: str = "zh") -> str:
        """返回 EUICCInfo2 的人类可读解读（zh 中文 / 其它为英文），JSON 另行取 info()。"""
        return describe_euicc_info(await self.info(), language, "EUICCInfo2")

    async def capacity(self, *, include_profiles: bool = True) -> dict:
        """读取剩余容量、逐卡近似大小与近似总容量。

        对应官方 Web「查看剩余可用容量」加 NekokoLPA2 的逐卡大小：
        * 剩余容量 = ``EUICCInfo2.extCardResource.freeNonVolatileMemory``，按
          官方 ``bytes/1024`` 两位小数显示为 KB；
        * 每张配置的近似大小 = ``ProfileInfo.profileSize``（tag 9F25，字节），
          由 ``rspCapability`` 的 ``profileSizeInProfilesInfoSupport``(bit 14) 控制；
        * **近似总容量** = sum(profileSize) + 剩余容量。

        ⚠ 协议（ETSI TS 102 226 / SGP.22）**没有**总容量字段，因此总容量只能
        这样估算，不含系统/文件系统开销，且只统计已报告 profileSize 的配置；
        未报告的配置其大小为 None。程序不会引入外部猜测的芯片容量。

        ``include_profiles=False`` 时不读取配置列表（省一次 BLE 交互），此时
        不统计逐卡大小与近似总容量。
        """
        self._ensure_open()
        info = await self.euicc_info2()
        profiles = await self.profiles() if include_profiles else []
        return capacity_data(info, profiles)

    async def capacity_explained(self, language: str = "zh") -> str:
        """``capacity()`` 的中/英文可读说明，适合直接打印到终端或弹窗。"""
        return describe_capacity(await self.capacity(), language)

    async def raw_apdu(self, hex_command: str) -> str:
        """发送一条原始 APDU（十六进制字符串），返回响应的十六进制字符串。

        ⚠ 高级/危险：原始指令可能修改卡片状态。发送后内部会话会标记为未初始化，
        下一条 ES10 命令会重新走 CLOSE/OPEN/SELECT 流程。
        """
        self._ensure_open()
        try:
            response = await self._euicc.send_command(h2b(hex_command), reinit_on_6881=False)
        finally:
            self._euicc.inited = False
        return b2h(response)

    async def rssi(self) -> Optional[int]:
        """尽力读取已连接链路的 RSSI(dBm)；Windows 恒返回 None（平台限制）。"""
        self._ensure_open()
        return await read_rssi(self._ble)

    # --- 配置管理（会改变卡片状态）------------------------------------------
    async def enable(self, iccid: str, *, reset: bool = True) -> bool:
        """启用配置。⚠ 会改变卡片状态，可能使手机短暂重新搜网。

        ``reset=True``（默认）在成功后发送软复位（``A0 3F``）让配置生效——
        官方 Web 在 EnableProfile 后同样跟一次 reset；CLI 与 TUI
        也走这条路径。传 ``reset=False`` 可跳过复位（例如批量操作后自行统一复位）。

        **返回值只代表 EnableProfile 成功**（卡片返回「已启用」(02) 也视为成功）；
        随后的软复位是尽力而为，复位失败不会改变返回值（需自行处理请用 ``reset()``）。
        """
        self._ensure_open()
        ok = bool(await self._sim.enable_profile(iccid))
        if ok and reset:
            await self._euicc.reset()
        return ok

    async def disable(self, iccid: str, *, reset: bool = True) -> bool:
        """停用配置。⚠ 会改变卡片状态；reset 语义同 :meth:`enable`。

        官方 Web 在 DisableProfile 后同样跟一次 reset。返回值只代表 DisableProfile
        成功，随后的软复位是尽力而为、失败不改变返回值。
        """
        self._ensure_open()
        ok = bool(await self._sim.disable_profile(iccid))
        if ok and reset:
            await self._euicc.reset()
        return ok

    async def delete(self, iccid: str) -> bool:
        """删除配置（不可逆）。⚠⚠ 高危：调用方必须先自行核对 ICCID。

        卡片要求目标处于停用状态，已启用的配置会返回 wrong-state(02)。
        删除会产生一条 DELETE 通知；通知的保留/删除策略见
        :meth:`send_notification`。
        """
        self._ensure_open()
        return bool(await self._sim.delete_profile(iccid))

    async def rename(self, iccid: str, nickname: str) -> bool:
        """修改配置昵称（UTF-8）。⚠ 会改变卡片状态，但可逆。"""
        self._ensure_open()
        return bool(await self._sim.set_nickname(iccid, nickname))

    async def reset(self) -> bool:
        """软复位 eUICC（A0 3F），让手机重新识别配置。⚠ 会短暂中断网络。

        尽力而为：返回 True 表示卡片**有至少两字节应答**（任意状态字；官方 Web 亦不检查
        SW）；无应答或截断响应（超时/断连）返回 False。会话已关闭时仍由
        ``_ensure_open`` 抛 ``RuntimeError``。调用方据此提示用户重连。
        """
        self._ensure_open()
        return await self._euicc.reset()

    async def set_tx_power(self, level: int) -> None:
        """设置 BLE 发射功率 0..4。⚠ 0=最小、4=最大；改错可能导致连不上。"""
        self._ensure_open()
        await self._euicc.set_tx_power(level)

    # --- 通知 ---------------------------------------------------------------
    async def notifications(self, operation: Optional[str] = None,
                            *, decoded: bool = True) -> list[dict] | bytes:
        """列出待发送通知。

        operation 可为 INSTALL / ENABLE / DISABLE / DELETE，None 表示全部。
        decoded=True 返回 dict 列表（index / profileManagementOperation /
        notificationAddress / iccid）；False 返回原始响应字节。
        """
        self._ensure_open()
        result = await self._sim.list_notifications(operation, decoded=decoded)
        return list(result) if decoded else bytes(result)

    async def retrieve_notification(self, seq: Optional[str] = None) -> bytes:
        """检索通知原始 TLV；seq 为十六进制序号，None 表示全部。"""
        self._ensure_open()
        return bytes(await self._sim.retrieve_notification(seq))

    async def send_notification(self, seq: str, gateway: Optional[Any] = None,
                                *, delete_after: bool = False) -> dict:
        """把通知发送给其 SM-DP+ 服务器。⚠ 会产生真实外部 HTTPS 请求。

        默认**保留**卡上的通知：官方 Web 在发送成功后总会删除，本项目刻意
        不同（删除不可逆，应由调用方决定）。传 ``delete_after=True`` 可在
        发送成功后删除该条通知，不分 INSTALL/ENABLE/DISABLE/DELETE。

        发送失败时通知永远保留，重试本方法即可，不要重复下载配置。
        """
        self._ensure_open()
        return dict(await self._sim.send_notification(
            seq, gateway or self._gateway, delete_after=delete_after))

    async def remove_notification(self, seq: str) -> bool:
        """直接从卡上丢弃一条通知（不发送给服务器）。⚠ 不可恢复。"""
        self._ensure_open()
        return bool(await self._sim.remove_notification(seq))

    # --- 固件 ---------------------------------------------------------------
    async def firmware_status(self) -> dict:
        """读取固件升级进度（crc / totalRows / currentRow）。只读。"""
        self._ensure_open()
        return dict(await self._euicc.check_upgrading())

    @staticmethod
    async def firmware_versions() -> dict:
        """查询官方固件版本列表（纯 HTTP，不需要 BLE 连接）。"""
        return dict(await WebAPI().firmware_versions())

    async def firmware_write(self, path: str, *, resume: bool = False,
                             log: Optional[Callable[[str], None]] = None) -> dict:
        """刷写本地厂商固件文本。⚠⚠⚠ 极高危：可能使卡片不可用。

        调用方必须自行确认；本方法不做二次询问。文件需含 F0 行与末尾 F2 行，
        并由倒数第二行提供 CRC。resume=True 时仅在 CRC 与总行数匹配后续传。

        返回 dict：
          status      "written"（已写入）或 "already-complete"（无需写入）
          start/rows  本次写入的起始行号与行数（already-complete 时 rows=0）
          totalRows   固件总行数
          reset       刷写后软复位是否获应答（True/False）；already-complete 时为 None
        """
        self._ensure_open()
        firmware = parse_firmware_text(Path(path).expanduser().read_text(encoding="utf-8"))
        progress = await self._euicc.check_upgrading()
        validate_firmware_progress(progress)
        rows = firmware["rows"]
        start = 1
        if resume:
            if progress["crc"] != firmware["crc"] or progress["totalRows"] != len(rows):
                raise ValueError("Firmware progress does not match this file")
            start = progress["currentRow"] + 1
        if start > len(rows):
            return {"status": "already-complete", "start": start, "rows": 0, "totalRows": len(rows), "reset": None}
        pending = rows[start - 1:]
        reset_ok = await self._sim.download_firmware(pending, len(rows), start, log or _QUIET)
        return {"status": "written", "start": start, "rows": len(pending), "totalRows": len(rows), "reset": bool(reset_ok)}

    # --- 下载安装 -----------------------------------------------------------
    async def download(self, activation_code: str, *, confirm_code: Optional[str] = None,
                       gateway: Optional[Any] = None,
                       log: Optional[Callable[[str], None]] = None) -> dict:
        """按 LPA 激活码下载并安装 eSIM 配置。⚠ 会写卡并产生外部 HTTPS 请求。

        activation_code 形如 ``LPA:1$<smdp>$<matchingId>[$$<confirmationCode>]``；
        ``$$`` 段嵌入的确认码会被直接使用，confirm_code 参数可覆盖它。确认码是否
        必填由 PrepareDownload（服务端签名 tag 01 === FF）判定，必填而缺失时抛
        ValueError。默认使用 DirectRSP（本机网络直连）；传 ``gateway=WebAPI()`` 可改用官方代理。
        安装期间 TX 功率临时提升到 4，成功或失败都会尝试恢复到 1。
        新配置默认处于停用状态，需要时再调用 enable()。
        """
        self._ensure_open()
        smdp, matching_id, embedded_cc = parse_activation_code(activation_code)
        effective_cc = (confirm_code or None) if confirm_code is not None else (embedded_cc or None)
        return dict(await download_profile(
            self._sim, self._euicc, smdp, matching_id, effective_cc,
            log=log or _QUIET, gateway=gateway or self._gateway,
        ))
