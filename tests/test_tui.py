import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from textual.widgets import Button, DataTable, Input, Label, Static

from beesim_i18n import TEXT, translate

from beesim_tui import build_app

class LanguageTests(unittest.TestCase):
    def test_language_catalog_is_complete_and_formats(self):
        for key, pair in TEXT.items():
            self.assertEqual(len(pair), 2, key)
            self.assertTrue(all(isinstance(value, str) and value for value in pair), key)
        self.assertEqual(translate("profile_count", "zh", count=2), "共 2 个配置。")
        self.assertEqual(translate("profile_count", "en", count=2), "2 profile(s).")
        self.assertIn("Windows", translate("rssi_unavailable", "zh"))
        self.assertIn("OS limitation", translate("rssi_unavailable", "en"))


class TUITests(unittest.IsolatedAsyncioTestCase):
    async def test_startup_requires_language_and_does_not_scan(self):
        app = build_app()()
        with patch("beesim_tui.connect", new=AsyncMock()) as connect:
            async with app.run_test(size=(110, 40)) as pilot:
                await pilot.pause()
                self.assertEqual(app.screen.__class__.__name__, "LanguageScreen")
                self.assertFalse(app.language_selected)
                await pilot.click("#lang-zh")
                await pilot.pause()
                self.assertTrue(app.language_selected)
                self.assertEqual(str(app.query_one("#btn-scan", Button).label), "扫描并连接")
                connect.assert_not_awaited()

    async def test_english_startup_and_language_switch(self):
        app = build_app()()
        async with app.run_test(size=(110, 40)) as pilot:
            await pilot.pause()
            await pilot.click("#lang-en")
            await pilot.pause()
            self.assertEqual(str(app.query_one("#btn-download", Button).label), "Download eSIM")
            app.action_language()
            await pilot.pause()
            await pilot.click("#lang-zh")
            await pilot.pause()
            self.assertEqual(str(app.query_one("#btn-download", Button).label), "下载 eSIM")
            self.assertEqual(app.sub_title, "蓝牙 eUICC 管理工具")

    async def test_bindings_localize_without_accumulating(self):
        app = build_app()(language="en")
        async with app.run_test(size=(110, 40)) as pilot:
            await pilot.pause()
            bindings = getattr(getattr(app, "_bindings", None), "key_to_bindings", None)
            if bindings is None:
                self.skipTest("Textual internal BindingsMap unavailable on this version")
            # 英文启动后 Footer 绑定描述应为英文，而非残留类级中文描述。
            self.assertEqual(app.screen.active_bindings["s"].binding.description, "Scan & Connect")
            count = len(bindings["s"])
            app.action_language()
            await pilot.pause()
            await pilot.click("#lang-zh")
            await pilot.pause()
            self.assertEqual(app.screen.active_bindings["s"].binding.description, "扫描并连接")
            self.assertEqual(len(bindings["s"]), count)   # 切换语言不累积绑定

    async def test_settings_show_detailed_hints_in_both_languages(self):
        for language, expected in (("zh", "ISO 7816-4"), ("en", "one-byte Lc")):
            with self.subTest(language=language):
                app = build_app()(language=language)
                async with app.run_test(size=(140, 50)) as pilot:
                    app.action_settings()
                    await pilot.pause()
                    hints = [str(w.render()) for w in app.screen.query(".field-hint")]
                    self.assertEqual(len(hints), 4)
                    self.assertTrue(all(len(h) > 40 for h in hints))
                    self.assertTrue(any(expected in h for h in hints), hints)

    async def test_settings_validate_and_localize(self):
        app = build_app()(language="zh")
        async with app.run_test(size=(110, 40)) as pilot:
            app.action_settings()
            await pilot.pause()
            app.screen.query_one("#field-store_max_lc", Input).value = "121"
            app.screen.query_one("#field-timeout", Input).value = "45"
            await pilot.click("#ok")
            await pilot.pause()
            self.assertEqual(app.settings["store_max_lc"], 121)
            self.assertEqual(app.settings["timeout"], 45)

    async def test_localized_profile_and_delete_cancel(self):
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(delete_profile=AsyncMock())
        app._profiles = [{"iccid": "8901", "profileState": "ON", "profileNickname": "中文[昵称]",
                          "serviceProviderName": "测试运营商", "profileName": "TestProfile", "profileClass": "operational"}]
        async with app.run_test(size=(110, 40)) as pilot:
            table = app.query_one("#profiles", DataTable)
            self.assertIn("中文[昵称]", str(table.get_row_at(0)[2]))      # 昵称列
            self.assertIn("已启用", str(table.get_row_at(0)[1]))
            self.assertIn("测试运营商", str(table.get_row_at(0)[3]))      # 服务商名称列
            self.assertIn("TestProfile", str(table.get_row_at(0)[4]))    # 配置名称列（官方亦有）
            app.action_delete()
            await pilot.pause()
            self.assertIn("无法撤销", str(app.screen.query_one("#dialog-q", Label).render()))
            await pilot.click("#cancel")
            app.sim.delete_profile.assert_not_awaited()

    async def test_profile_switch_resets_euicc(self):
        # 官方 Web 在 Enable/Disable 后复位；TUI 切换成功后同样复位 eUICC。
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(
            enable_profile=AsyncMock(return_value=True),
            disable_profile=AsyncMock(return_value=True),
            get_profiles=AsyncMock(return_value=[]),
        )
        app.euicc = SimpleNamespace(reset=AsyncMock(), t=SimpleNamespace(closed=False))
        app._profiles = [{"iccid": "8901", "profileState": "OFF",
                          "profileNickname": "Test", "profileClass": "test"}]
        async with app.run_test(size=(110, 40)) as pilot:
            app.action_enable()
            await pilot.pause()
            await app.workers.wait_for_complete()
            app.sim.enable_profile.assert_awaited_once_with("8901")
            app.euicc.reset.assert_awaited_once()

    async def test_profile_refresh_failure_does_not_fail_operation(self):
        # 切换已成功、仅刷新失败时：记录“刷新失败”，但不把操作报为失败，也不误断连。
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(enable_profile=AsyncMock(return_value=True),
                                  get_profiles=AsyncMock(side_effect=RuntimeError("BLE dropped")))
        app.euicc = SimpleNamespace(reset=AsyncMock(), t=SimpleNamespace(closed=False))
        app._profiles = [{"iccid": "8901", "profileState": "OFF",
                          "profileNickname": "Test", "profileClass": "test"}]
        logs = []
        async with app.run_test(size=(110, 40)) as pilot:
            app.log_line = logs.append
            app.action_enable()
            await pilot.pause()
            await app.workers.wait_for_complete()
            app.sim.enable_profile.assert_awaited_once_with("8901")
            app.sim.get_profiles.assert_awaited()
            self.assertTrue(any("刷新失败" in message for message in logs), logs)
            self.assertFalse(any("启用失败" in message for message in logs), logs)
            self.assertFalse(app.busy)
            self.assertIsNotNone(app.client)         # closed=False -> 未误断连

    async def test_job_disconnects_when_action_fails_and_transport_closed(self):
        # 动作本身失败且传输层已失效（closed=True）时，_job 必须清理连接。
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(side_effect=RuntimeError("BLE dropped")))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=True))
        app._profiles = []
        async with app.run_test(size=(110, 40)) as pilot:
            app.action_refresh()
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertIsNone(app.client)

    async def test_profile_refresh_failure_disconnects_when_transport_closed(self):
        # 传输层已失效（closed=True）时，刷新失败应清理连接，避免 UI 假装仍连接；
        # 此时复位未执行，文案应为“未执行复位”（apply_reset_skipped）。
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(enable_profile=AsyncMock(return_value=True),
                                  get_profiles=AsyncMock(side_effect=RuntimeError("BLE dropped")))
        app.euicc = SimpleNamespace(reset=AsyncMock(), t=SimpleNamespace(closed=True))
        app._profiles = [{"iccid": "8901", "profileState": "OFF",
                          "profileNickname": "Test", "profileClass": "test"}]
        logs = []
        async with app.run_test(size=(110, 40)) as pilot:
            app.log_line = logs.append
            app.action_enable()
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertIsNone(app.client)
            self.assertTrue(any("未执行复位" in message for message in logs), logs)

    async def test_profile_switch_reset_no_response_keeps_live_session(self):
        # 连接仍在但复位无应答（reset=False, closed=False）→ 记 apply_reset_failed，不断连。
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(enable_profile=AsyncMock(return_value=True),
                                  get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(reset=AsyncMock(return_value=False), t=SimpleNamespace(closed=False))
        app._profiles = [{"iccid": "8901", "profileState": "OFF",
                          "profileNickname": "Test", "profileClass": "test"}]
        logs = []
        async with app.run_test(size=(110, 40)) as pilot:
            app.log_line = logs.append
            app.action_enable()
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertTrue(any("复位未获应答" in message for message in logs), logs)
            self.assertIsNotNone(app.client)   # closed=False -> 不误断连

    async def test_profile_switch_reset_no_response_disconnects_when_closed(self):
        # 复位无应答且传输层已失效（closed=True）→ 记 apply_reset_failed 并清理会话。
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(enable_profile=AsyncMock(return_value=True),
                                  get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(reset=AsyncMock(return_value=False), t=SimpleNamespace(closed=True))
        app._profiles = [{"iccid": "8901", "profileState": "OFF",
                          "profileNickname": "Test", "profileClass": "test"}]
        logs = []
        async with app.run_test(size=(110, 40)) as pilot:
            app.log_line = logs.append
            app.action_enable()
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertTrue(any("复位未获应答" in message for message in logs), logs)
            self.assertIsNone(app.client)   # closed=True -> 已清理会话

    async def test_connection_initialization_failure_disconnects(self):
        app = build_app()(language="en")
        client = SimpleNamespace(address="test", disconnect=AsyncMock())
        sim = SimpleNamespace(get_eid=AsyncMock(side_effect=RuntimeError("SELECT failed")))
        e = SimpleNamespace(on_log=None)
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.connect", new=AsyncMock(return_value=(client, sim, e))):
                app.action_scan()
                await pilot.pause()
                await app.workers.wait_for_complete()
                self.assertIsNone(app.client)
                self.assertFalse(app.busy)
                client.disconnect.assert_awaited_once()

    async def test_both_languages_have_confirmation_and_power_dialogs(self):
        for language, cancel in (("zh", "取消"), ("en", "Cancel")):
            app = build_app()(language=language)
            app.client = SimpleNamespace(disconnect=AsyncMock())
            app.sim = SimpleNamespace(set_tx_power=AsyncMock())
            async with app.run_test(size=(110, 40)) as pilot:
                app.action_txpower()
                await pilot.pause()
                self.assertEqual(str(app.screen.query_one("#cancel", Button).label), cancel)
                await pilot.click("#cancel")
                app.sim.set_tx_power.assert_not_awaited()

    async def test_connect_refresh_and_disconnect(self):
        app = build_app()(language="zh")
        client = SimpleNamespace(address="test", disconnect=AsyncMock())
        sim = SimpleNamespace(get_eid=AsyncMock(return_value="1234"), get_profiles=AsyncMock(return_value=[]))
        e = SimpleNamespace(on_log=None, t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.connect", new=AsyncMock(return_value=(client, sim, e))):
                app.action_scan()
                await pilot.pause()
                self.assertIs(app.client, client)
                self.assertFalse(app.busy)
                sim.get_profiles.assert_awaited_with("5C075A9F7090919295")
                app.action_disconnect()
                await pilot.pause()
                self.assertIsNone(app.client)
                client.disconnect.assert_awaited_once()

    async def test_physical_disconnect_updates_ui(self):
        app = build_app()(language="zh")
        client = SimpleNamespace(is_connected=False, disconnect=AsyncMock())
        app.client = client
        app.sim = SimpleNamespace()
        async with app.run_test(size=(110, 40)) as pilot:
            app._rssi_monitor()
            await pilot.pause()
            self.assertIsNone(app.client)
            self.assertTrue(app.query_one("#btn-refresh", Button).disabled)

    async def test_download_requests_confirmation_code_and_three_route_options(self):
        from beesim_web import WebAPI
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.download_profile", new=AsyncMock()) as download:
                app.action_download()
                await pilot.pause()
                app.screen.query_one(Input).value = "LPA:1$rsp.example.com$test$$1"
                await pilot.click("#ok")
                await pilot.pause()
                self.assertIn("确认码", str(app.screen.query_one("#dialog-q", Label).render()))
                app.screen.query_one(Input).value = "1234"
                await pilot.click("#ok")
                await pilot.pause()
                # 三选一路由对话框：直连 / BeeSIM 中转 / 取消
                self.assertIsNotNone(app.screen.query_one("#route-direct", Button))
                self.assertIsNotNone(app.screen.query_one("#route-proxy", Button))
                self.assertIsNotNone(app.screen.query_one("#route-cancel", Button))
                self.assertTrue(app.screen.query_one("#route-direct", Button).has_focus)   # 默认焦点直连
                download.assert_not_awaited()
                await pilot.click("#route-proxy")
                await pilot.pause()
                await app.workers.wait_for_complete()
                self.assertEqual(download.call_args.args[4], "1234")
                self.assertIsInstance(download.call_args.kwargs["gateway"], WebAPI)

    async def test_download_route_direct_clears_embedded_code(self):
        from beesim_web import DirectRSP
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.download_profile", new=AsyncMock()) as download:
                app.action_download()
                await pilot.pause()
                app.screen.query_one(Input).value = "LPA:1$rsp.example.com$test$$1"  # 内嵌确认码 "1"
                await pilot.click("#ok")
                await pilot.pause()
                app.screen.query_one(Input).value = ""   # 用户清空内嵌码
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#route-direct")
                await pilot.pause()
                await app.workers.wait_for_complete()
                download.assert_awaited_once()
                self.assertIsNone(download.call_args.args[4])                 # 清空后不再恢复内嵌 "1"
                self.assertIsInstance(download.call_args.kwargs["gateway"], DirectRSP)

    async def test_default_download_gateway_is_direct(self):
        from beesim_web import DirectRSP
        self.assertIsInstance(build_app()().gateway, DirectRSP)

    async def test_download_route_direct_overrides_proxy_default(self):
        from beesim_web import DirectRSP, WebAPI
        app = build_app()(language="zh", gateway=WebAPI())
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.download_profile", new=AsyncMock()) as download:
                app.action_download()
                await pilot.pause()
                app.screen.query_one(Input).value = "LPA:1$rsp.example.com$test"
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#route-direct")     # 选直连覆盖代理默认
                await pilot.pause()
                await app.workers.wait_for_complete()
                self.assertIsInstance(download.call_args.kwargs["gateway"], DirectRSP)

    async def test_download_route_proxy_reuses_configured_gateway(self):
        from beesim_web import WebAPI
        proxy = WebAPI()
        app = build_app()(language="zh", gateway=proxy)
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.download_profile", new=AsyncMock()) as download:
                app.action_download()
                await pilot.pause()
                app.screen.query_one(Input).value = "LPA:1$rsp.example.com$test"
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#route-proxy")      # 复用已配置的 WebAPI 实例
                await pilot.pause()
                await app.workers.wait_for_complete()
                self.assertIs(download.call_args.kwargs["gateway"], proxy)

    async def test_download_route_cancel_aborts(self):
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.download_profile", new=AsyncMock()) as download:
                app.action_download()
                await pilot.pause()
                app.screen.query_one(Input).value = "LPA:1$rsp.example.com$test"
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#ok")   # 确认码留空
                await pilot.pause()
                await pilot.click("#route-cancel")
                await pilot.pause()
                download.assert_not_awaited()

    async def test_download_route_escape_aborts(self):
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_profiles=AsyncMock(return_value=[]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            with patch("beesim_tui.download_profile", new=AsyncMock()) as download:
                app.action_download()
                await pilot.pause()
                app.screen.query_one(Input).value = "LPA:1$rsp.example.com$test"
                await pilot.click("#ok")
                await pilot.pause()
                await pilot.click("#ok")   # 确认码留空
                await pilot.pause()
                self.assertIsNotNone(app.screen.query_one("#route-direct", Button))
                await pilot.press("escape")   # Esc 关闭路由框 = 取消
                await pilot.pause()
                download.assert_not_awaited()

    async def test_firmware_invalid_progress_stops_before_write(self):
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(download_firmware=AsyncMock())
        app.euicc = SimpleNamespace(check_upgrading=AsyncMock(
            return_value={"crc": "ABCD", "totalRows": 2, "currentRow": 3}),
            t=SimpleNamespace(closed=False))
        logs = []
        async with app.run_test(size=(110, 40)) as pilot:
            app.log_line = logs.append
            with patch("beesim_tui.Path.read_text", return_value="dummy"), \
                    patch("beesim_tui.parse_firmware_text", return_value={"rows": ["F001", "F200"], "crc": "ABCD"}):
                app.action_firmware()
                await pilot.pause()
                app.screen.query_one(Input).value = "dummy"
                await pilot.click("#ok")
                await pilot.pause()
                await app.workers.wait_for_complete()
            app.sim.download_firmware.assert_not_awaited()
            self.assertTrue(any("进度无效" in message for message in logs), logs)

    async def test_info_screen_shows_json_and_chinese_explanation(self):
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(get_euicc_info2=AsyncMock(
            return_value={"svn": "v2.2.2", "euiccFirmwareVer": "v1.3.6", "raw": "BF22"}))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            app.action_info()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()   # 让 worker 推送的 InfoScreen 完成布局
            self.assertEqual(app.screen.__class__.__name__, "InfoScreen")
            self.assertIn('"svn": "v2.2.2"',
                          str(app.screen.query_one("#info-raw", Static).render()))
            self.assertIn("SGP.22 规范版本",
                         str(app.screen.query_one("#info-explain", Static).render()))
            # Button.press() 不依赖坐标，避免无头环境下布局未刷新时 click 落空（flaky）。
            app.screen.query_one("#ok", Button).press()
            await pilot.pause()
            self.assertNotEqual(app.screen.__class__.__name__, "InfoScreen")

    async def test_capacity_screen_shows_free_per_profile_and_approx_total(self):
        app = build_app()(language="zh")
        app.client = SimpleNamespace(disconnect=AsyncMock())
        app.sim = SimpleNamespace(
            get_euicc_info2=AsyncMock(return_value={
                "extCardResource": {"installedApplication": 0,
                                    "freeNonVolatileMemory": 21217,
                                    "freeVolatileMemory": 5048}}),
            get_profiles=AsyncMock(return_value=[
                {"iccid": "8901", "profileNickname": "A", "profileSize": 20480},
                {"iccid": "8902", "profileNickname": "B", "profileSize": 40960},
            ]))
        app.euicc = SimpleNamespace(t=SimpleNamespace(closed=False))
        async with app.run_test(size=(110, 40)) as pilot:
            app.action_capacity()
            await pilot.pause()
            await app.workers.wait_for_complete()
            self.assertEqual(app.screen.__class__.__name__, "InfoScreen")
            body = str(app.screen.query_one("#info-explain", Static).render())
            self.assertIn("20.72KB", body)   # 剩余可用容量（官方换算）
            self.assertIn("A: 20.00KB", body)  # 逐卡近似大小
            self.assertIn("近似总容量", body)  # 已安装合计 + 剩余
