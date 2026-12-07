# 假回锁 6.2.228

- 参考 qc-hawi-customloader 驱动的两处处理，按指令特征适配原厂加载器。
- 同步 Hawi 的 Superfastboot 分区枚举与槽位识别修复。
- 补充第二种启动状态特征、输出文件防覆盖和修补匹配结果检查。
- 修正 EXT4 校验、卸载顺序、FAT 几何检查与默认 Android 入口选择。
- 删除 super 修补入口及原生处理代码，仅保留 vendor_boot 可选修补。
