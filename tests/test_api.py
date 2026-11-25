"""Regression tests for the public beesim_api.BeeSIMClient facade.

These tests are fully offline: the BLE/eUICC layers are replaced with mocks.
They verify the contract other programs rely on, not the protocol itself
(that is covered by test_protocol.py / test_web.py).
"""

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from beesim_api import BeeSIMClient, connect_card


def make_client():
    ble = SimpleNamespace(address="AA:BB:CC:DD:EE:FF", disconnect=AsyncMock())
    sim = SimpleNamespace(
        protocol="gsma/rsp/v2.2.2",
        get_eid=AsyncMock(return_value="89049032000001000000296032006412"),
        get_profiles=AsyncMock(return_value=[
            {"iccid": "8901", "profileState": "ON", "profileNickname": "A", "profileSize": 20480},
            {"iccid": "8902", "profileState": "OFF", "profileNickname": "B"},
        ]),
        get_euicc_info1=AsyncMock(return_value={"svn": "v2.2.2"}),
        get_euicc_info2=AsyncMock(return_value={
            "svn": "v2.2.2", "raw": "BF228202B4",
            "extCardResource": {"installedApplication": 0,
                                "freeNonVolatileMemory": 21217,
                                "freeVolatileMemory": 5048}}),
        list_notifications=AsyncMock(return_value=[{"index": "01"}]),
        retrieve_notification=AsyncMock(return_value=b"\xbf\x2b\x00"),
        send_notification=AsyncMock(return_value={"index": "01"}),
        remove_notification=AsyncMock(return_value=True),
        enable_profile=AsyncMock(return_value=True),
        disable_profile=AsyncMock(return_value=True),
        delete_profile=AsyncMock(return_value=True),
        set_nickname=AsyncMock(return_value=True),
        download_firmware=AsyncMock(),
    )
    euicc = SimpleNamespace(
        check_upgrading=AsyncMock(return_value={"crc": "ABCD", "totalRows": 2, "currentRow": 0}),
        reset=AsyncMock(),
        set_tx_power=AsyncMock(),
        send_command=AsyncMock(return_value=b"\x90\x00"),
        inited=True,
    )
    return BeeSIMClient(ble, sim, euicc)


class PublicApiTests(unittest.IsolatedAsyncioTestCase):
    async def test_context_manager_closes_ble_and_is_idempotent(self):
        card = make_client()
        async with card as opened:
            self.assertIs(opened, card)
            self.assertFalse(card.closed)
            self.assertEqual(card.address, "AA:BB:CC:DD:EE:FF")
            self.assertEqual(card.protocol, "gsma/rsp/v2.2.2")
        self.assertTrue(card.closed)
        card._ble.disconnect.assert_awaited_once()
        await card.close()
        card._ble.disconnect.assert_awaited_once()

    async def test_closed_client_refuses_further_operations(self):
        card = make_client()
        await card.close()
        with self.assertRaisesRegex(RuntimeError, "closed"):
            await card.eid()

    async def test_close_propagates_failure_and_allows_retry(self):
        card = make_client()
        card._ble.disconnect = AsyncMock(side_effect=[ConnectionError("drop"), None])
        with self.assertRaises(ConnectionError):
            await card.close()
        self.assertFalse(card.closed)          # 断开失败不标记关闭，允许重试清理
        await card.close()
        self.assertTrue(card.closed)
        self.assertEqual(card._ble.disconnect.await_count, 2)

    async def test_aexit_suppresses_cleanup_error_without_masking(self):
        card = make_client()
        card._ble.disconnect = AsyncMock(side_effect=ConnectionError("drop"))
        with self.assertRaisesRegex(KeyError, "business"):   # 清理失败不掩盖业务异常
            async with card:
                raise KeyError("business")

    async def test_aexit_propagates_cleanup_error_on_normal_exit(self):
        card = make_client()
        card._ble.disconnect = AsyncMock(side_effect=ConnectionError("drop"))
        with self.assertRaises(ConnectionError):   # 正常退出时清理失败应抛出
            async with card:
                pass
        self.assertFalse(card.closed)              # 可重试清理

    async def test_close_concurrent_calls_disconnect_once(self):
        card = make_client()

        async def slow_disconnect():
            await asyncio.sleep(0)   # 让出事件循环，使并发任务真正交叠（否则测试无守卫力）
        card._ble.disconnect = AsyncMock(side_effect=slow_disconnect)
        await asyncio.gather(card.close(), card.close())
        card._ble.disconnect.assert_awaited_once()   # 并发 close 只断开一次
        self.assertTrue(card.closed)

    async def test_close_cancellation_allows_retry(self):
        card = make_client()

        async def hang():
            await asyncio.Event().wait()   # 永久挂起，模拟 disconnect 卡住
        card._ble.disconnect = AsyncMock(side_effect=hang)
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(card.close(), 0.05)
        self.assertFalse(card.closed)      # 取消后回退，可重试
        card._ble.disconnect = AsyncMock()
        await card.close()
        self.assertTrue(card.closed)

    async def test_close_concurrent_failure_reaches_all_callers(self):
        card = make_client()
        started, release = asyncio.Event(), asyncio.Event()

        async def gated_disconnect():
            started.set()
            await release.wait()
            raise ConnectionError("drop")
        card._ble.disconnect = AsyncMock(side_effect=gated_disconnect)
        first = asyncio.create_task(card.close())
        await started.wait()                        # 断开已在进行
        second = asyncio.create_task(card.close())  # 后来者必须等待并共享终态
        await asyncio.sleep(0)
        release.set()
        results = await asyncio.gather(first, second, return_exceptions=True)
        self.assertEqual([type(r) for r in results], [ConnectionError, ConnectionError])
        card._ble.disconnect.assert_awaited_once()  # 仍然只断开一次
        self.assertFalse(card.closed)               # 两者都可重试

    async def test_close_cancelling_one_waiter_keeps_disconnect_alive(self):
        card = make_client()
        started, release = asyncio.Event(), asyncio.Event()

        async def gated_disconnect():
            started.set()
            await release.wait()
        card._ble.disconnect = AsyncMock(side_effect=gated_disconnect)
        first = asyncio.create_task(card.close())
        await started.wait()
        second = asyncio.create_task(card.close())
        await asyncio.sleep(0)
        second.cancel()                             # 只取消等待方，不应中止断开
        with self.assertRaises(asyncio.CancelledError):
            await second
        self.assertIsNotNone(card._closing)        # 那次断开仍在进行
        release.set()
        await first
        card._ble.disconnect.assert_awaited_once()
        self.assertTrue(card.closed)

    async def test_close_waiter_keeps_its_attempt_result_across_a_retry(self):
        # 首次断开失败后、等待方被唤醒之前，另一个 task 已开启重试并开始新的尝试：
        # 等待方仍须收到"它所加入的那一次"的异常，不能读到被新尝试重置的状态。
        eager = getattr(asyncio, "eager_task_factory", None)
        if eager is None:
            self.skipTest("needs asyncio.eager_task_factory (Python 3.12+)")
        loop = asyncio.get_running_loop()
        loop.set_task_factory(eager)          # create_task 同步运行到第一个 await
        started, release, release_retry = asyncio.Event(), asyncio.Event(), asyncio.Event()
        retries = []

        async def gated_disconnect():
            started.set()
            await release.wait()
            # 抢在 finally 的 done.set() 之前入队：重试先于等待方被唤醒开启新尝试
            loop.call_soon(lambda: retries.append(asyncio.create_task(card.close())))
            raise ConnectionError("drop")

        async def gated_retry():
            await release_retry.wait()
            raise ConnectionError("drop again")

        try:
            card = make_client()
            card._ble.disconnect = AsyncMock(side_effect=gated_disconnect)
            first = asyncio.create_task(card.close())
            await started.wait()
            waiter = asyncio.create_task(card.close())   # 加入第一次尝试
            await asyncio.sleep(0)
            card._ble.disconnect.side_effect = gated_retry
            release.set()
            with self.assertRaises(ConnectionError):     # 不是被重试重置后的"成功"
                await waiter
            self.assertEqual(len(retries), 1)
            release_retry.set()
            with self.assertRaises(ConnectionError):
                await retries[0]
            with self.assertRaises(ConnectionError):
                await first
            self.assertEqual(card._ble.disconnect.await_count, 2)   # 两次尝试各断开一次
            self.assertFalse(card.closed)
        finally:
            loop.set_task_factory(None)

    async def test_aexit_lets_cancellation_win_over_business_error(self):
        card = make_client()
        card._ble.disconnect = AsyncMock(side_effect=asyncio.CancelledError())
        with self.assertRaises(asyncio.CancelledError):   # 取消按惯例穿透，不被抑制
            async with card:
                raise KeyError("business")
        self.assertFalse(card.closed)              # 回退，可重试

    async def test_closed_reflects_transport_invalidation(self):
        card = make_client()
        self.assertFalse(card.closed)
        card._euicc.t = SimpleNamespace(closed=True)   # 超时/断连使传输层失效
        self.assertTrue(card.closed)

    async def test_reset_returns_bool(self):
        card = make_client()
        card._euicc.reset = AsyncMock(return_value=True)
        self.assertTrue(await card.reset())
        card._euicc.reset = AsyncMock(return_value=False)
        self.assertFalse(await card.reset())

    async def test_firmware_write_rejects_invalid_progress(self):
        card = make_client()
        card._euicc.check_upgrading = AsyncMock(return_value={"crc": "ABCD", "totalRows": 2, "currentRow": 3})
        with patch("beesim_api.Path.read_text", return_value="dummy"), \
                patch("beesim_api.parse_firmware_text", return_value={"rows": ["F001", "F200"], "crc": "ABCD"}):
            with self.assertRaisesRegex(ValueError, "Invalid firmware progress"):
                await card.firmware_write("dummy")

    async def test_firmware_write_return_includes_reset(self):
        card = make_client()
        card._sim.download_firmware = AsyncMock(return_value=False)
        with patch("beesim_api.Path.read_text", return_value="dummy"), \
                patch("beesim_api.parse_firmware_text", return_value={"rows": ["F001", "F200"], "crc": "ABCD"}):
            card._euicc.check_upgrading = AsyncMock(return_value={"crc": "ABCD", "totalRows": 2, "currentRow": 0})
            result = await card.firmware_write("dummy")
            self.assertEqual(result["status"], "written")
            self.assertFalse(result["reset"])
            card._euicc.check_upgrading = AsyncMock(return_value={"crc": "ABCD", "totalRows": 2, "currentRow": 2})
            result = await card.firmware_write("dummy", resume=True)
            self.assertEqual(result["status"], "already-complete")
            self.assertIsNone(result["reset"])

    async def test_connect_card_shares_gateway_and_validates_settings(self):
        from beesim_web import DirectRSP, WebAPI
        fake_connect = AsyncMock(return_value=(
            SimpleNamespace(address="AA", disconnect=AsyncMock()),
            SimpleNamespace(), SimpleNamespace()))
        with patch("beesim_api.connect", new=fake_connect):
            card = await connect_card()
            self.assertIsInstance(card._gateway, DirectRSP)   # None -> 默认本机网络直连
            marker = object()
            self.assertIs((await connect_card(gateway=marker))._gateway, marker)
            proxy = WebAPI()
            self.assertIs((await connect_card(gateway=proxy))._gateway, proxy)
            for bad in ({"timeout": 0}, {"channel": 4}, {"store_max_lc": 300}, {"delay_over_counter": -1}):
                with self.assertRaises(ValueError):
                    await connect_card(**bad)
            self.assertEqual(fake_connect.await_count, 3)   # 默认直连 + 自定义 + 显式代理；非法参数在连接前失败

    async def test_read_methods_delegate_and_return_plain_data(self):
        card = make_client()
        self.assertEqual(await card.eid(), "89049032000001000000296032006412")
        self.assertEqual([p["iccid"] for p in await card.profiles()], ["8901", "8902"])
        self.assertEqual((await card.info())["svn"], "v2.2.2")
        self.assertIn("SGP.22 规范版本", await card.info_explained("zh"))
        self.assertEqual(await card.notifications(), [{"index": "01"}])
        self.assertEqual(await card.retrieve_notification("01"), b"\xbf\x2b\x00")
        self.assertEqual(await card.firmware_status(),
                         {"crc": "ABCD", "totalRows": 2, "currentRow": 0})
        self.assertEqual(await card.rssi(), None)

    async def test_capacity_matches_official_display_and_sums_profiles(self):
        card = make_client()
        data = await card.capacity()
        self.assertEqual(data["freeBytes"], 21217)
        self.assertEqual(data["freeKB"], "20.72KB")
        # 只有 8901 报告了 profileSize，8902 未报告
        self.assertEqual(data["installedBytes"], 20480)
        self.assertEqual(data["totalBytesApprox"], 20480 + 21217)
        self.assertEqual(data["profilesWithSize"], 1)
        self.assertIn("近似总容量", await card.capacity_explained())
        skip = await card.capacity(include_profiles=False)
        self.assertIsNone(skip["totalBytesApprox"])
        self.assertEqual(skip["profiles"], [])

    async def test_enable_disable_reset_by_default(self):
        card = make_client()
        self.assertTrue(await card.enable("8901"))
        card._euicc.reset.assert_awaited_once()
        self.assertTrue(await card.disable("8901", reset=False))
        card._euicc.reset.assert_awaited_once()

    async def test_enable_unaffected_by_reset_result(self):
        card = make_client()
        card._euicc.reset = AsyncMock(return_value=False)   # 复位无应答
        self.assertTrue(await card.enable("8901"))          # 启用成功仍返回 True（best-effort 复位）

    async def test_download_parses_activation_code_and_embedded_confirmation(self):
        card = make_client()
        with patch("beesim_api.download_profile", new=AsyncMock(return_value={"iccid": "8901"})) as dl:
            result = await card.download("LPA:1$rsp.example.com$MATCH")
            self.assertEqual(result, {"iccid": "8901"})
            self.assertEqual(dl.call_args.args[2], "rsp.example.com")
            self.assertEqual(dl.call_args.args[3], "MATCH")
            self.assertIsNone(dl.call_args.args[4])               # 无嵌入确认码
            await card.download("1$rsp.example.com$MATCH$$ABC123")
            self.assertEqual(dl.call_args.args[4], "ABC123")      # 使用嵌入确认码
            await card.download("1$rsp.example.com$MATCH$$ABC123", confirm_code="9999")
            self.assertEqual(dl.call_args.args[4], "9999")        # 显式覆盖嵌入
            await card.download("1$rsp.example.com$MATCH$$ABC123", confirm_code="")
            self.assertIsNone(dl.call_args.args[4])               # 显式空串可清空内嵌确认码

    async def test_delete_and_notification_delegation(self):
        card = make_client()
        self.assertTrue(await card.delete("8901"))
        self.assertTrue(await card.rename("8901", "work"))
        self.assertTrue(await card.remove_notification("01"))
        self.assertEqual(await card.send_notification("01"), {"index": "01"})
        await card.send_notification("01", delete_after=True)
        card._sim.send_notification.assert_awaited_with("01", None, delete_after=True)
        self.assertEqual(await card.raw_apdu("A03F000000"), "9000")
        self.assertFalse(card._euicc.inited)


if __name__ == "__main__":
    unittest.main()
