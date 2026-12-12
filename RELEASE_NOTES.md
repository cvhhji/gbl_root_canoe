# 假回锁 6.2.243

修复用过旧版模块或应用后，安装时因菜单配置不兼容而中止的问题。

- 补齐缺失的配置记录；旧数据仍完整时，恢复语言和默认启动项，保留已有文件。
- 只安装 OTA 助手时跳过菜单配置处理。
- 精简安装界面，详细输出保留在模块 `tmp/install.log`。

已用旧配置副本和复现样本检查安装流程及语言写入、重新挂载、读回。出问题的第三方设备暂时没有新测试结果。

安装模块下载 `magisk_module.zip`；手动修补下载对应系统的工具包。

[使用文档](https://github.com/cvhhji/gbl_root_canoe/wiki) · [配套应用](https://github.com/cvhhji/gbl_root_manager/releases/latest)
