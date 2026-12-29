# xigua v3 (PJA110) 工程说明

- 底座：`justinthebergejr/UniXNU-salami` @ `27457c5e56785e0d68a6696026cc7615f6155ca1`（已在 SM8550 真机进入 SpringBoard）。
- UniXNU pin：`00f47f6875749dec49bb782718dff1de28006856`；Mu-Silicium pin：`147965d764700d020b3b76b025573d617592dabf`；sm8550 feed pin：`97665e28578483082b674e8375a8fa65f4cf49cf`。
- PJA110 固件 FD：`prebuilt/SILICIUM_UEFI.fd`，3,145,728 B（0x300000），sha256 `ab164641587d5fd8d8e15ad460312584e01900dc0aeb0e6c76f348e2838bba9d`。
- PJA110 固件 DTB：`prebuilt/pja110.dtb`，3,225 B，sha256 `3f1ac360b0c3b78006109740a18067cedc3be78c09fa4d28c09ce1d82f697b35`（v1 真机进菜单同款，含 `splash_region` / `cont_splash_region`）。
- FD 运行参数（由 v1 真机镜像实测确认）：BootShim `0x150` 字节，ARM64 header `text_offset = 0xA7100000`，FD base `0xA7100000`、size `0x300000`，`requires_kernel_header = true`，gzip 压缩，末尾追加未压缩 DTB。
- v3 门禁对齐：boot header v4、`embed_ramdisk_in_kernel = true`、`ramdisk_compression = "uefi-chunks"`、`UNXNFAT1` magic（由 UniXNU `bootimg.py` embed 分支保证）、`data_seed_tool` + `make-data-seed.py` 生成真实 Data seed（`data.dbr`）与 trust cache、`runtime` 启用、`panic_screen = true` + `-v serial=3`。
- `chip_id = "8140"`（33088 十进制 = 0x8140 十六进制字符串，与 iOS 27.0.1 profile 的 chip_id 33088 一致）。
- ADT 硬件树 `dts/xigua.dts`：model `OnePlus Ace 2 Pro PJA110`，compatible `oneplus,pja110` / `qcom,sm8550`；单段 `memory@80000000`（2 GiB DRAM handoff window，`payload.dram_size = "0x80000000"` 与之严格相等）；`splash_region` 保持 `0xb8000000 + 0x2b00000`（与 PJA110 实测一致）。
- 未并入的旧第三版基线 fork-only 项：bindfs 补丁缺先导函数、ath12k 补丁路径不匹配、native-metal 依赖特定 fork 提交 `fca69623`（公开仓无法重现完整编译），为保证可编性与真机可验证性不混入。
- 分区红线：PJA110 当前 GPT 没有名为 `unixnu` 的分区（userdata 顶到盘尾）。`[userdata]` 中 LBA 仅为占位。本项目 CI 与脚本**绝不执行 flash/erase/format/改 GPT**。第一阶段仅交付完整 `boot.img` 供 `fastboot boot` 纯内存试跑，预期可见 UniXNU 菜单、XNU `-v` 内核日志或屏幕 panic 原因；真正挂载系统桌面所需的 `unixnu` 分区方案须另行评估并经用户批准。
