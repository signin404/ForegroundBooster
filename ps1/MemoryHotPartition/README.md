# Windows 内存热分区管理脚本(MemoryHotPartition)

基于 Windows 10+ 原生(未公开文档)内存分区 API 的 PowerShell 实现 —— 按配置文件规则把系统物理内存划出独立分区,实现物理内存隔离、独立页面管理、硬占用与工作负载资源保障。

- 脚本:[MemoryHotPartition.ps1](MemoryHotPartition.ps1)
- 示例配置:[partitions.example.json](partitions.example.json)

---

## 目录

1. [功能总览](#1-功能总览)
2. [快速开始](#2-快速开始)
3. [六种运行模式](#3-六种运行模式)
4. [配置文件说明](#4-配置文件说明)
5. [宣传文案 ↔ 真实 API 对照表](#5-宣传文案--真实-api-对照表)
6. [接口现实与重要限制](#6-接口现实与重要限制)
7. [对象生命周期与锚定进程](#7-对象生命周期与锚定进程)
8. [安全性设计](#8-安全性设计)
9. [故障排查](#9-故障排查)
10. [附录 A:API 依据与交叉验证信源](#附录-aapi-依据与交叉验证信源)

---

## 1. 功能总览

| 宣传文案中的能力 | 本脚本实现 |
|---|---|
| 物理内存隔离 | `NtCreatePartition` 在系统分区之下创建命名子分区 |
| 独立页面管理(各分区自己的 Free/Zeroed/Standby 链表) | `NtManagePartition` 类 0 查询 `MEMORY_PARTITION_CONFIGURATION_INFORMATION`,逐分区输出页链表统计 |
| 内存资源控制(划出 100MB 硬占用) | `NtManagePartition` 类 1(`SystemMemoryPartitionMoveMemory`)把物理页从系统分区分批移入子分区 |
| 页面优先级管理(Standby 按优先级组织) | 查询 `StandbyPageCountByPriority[0..7]`(Win10 1703+) |
| 工作负载资源保障(游戏/虚拟化) | `SetInformationJobObject(JobObjectMemoryPartitionInformation=43)` 把进程绑入分区 Job |
| 规则模式(文件配置,手动生效) | JSON 配置 + Apply/Watch/Status/Undo 四模式,无全局模式 |

与"内存限制"的本质区别(文案原话的工程含义):内存限制只给进程设提交上限(软限,不划物理内存);内存分区把物理页真正搬进独立资源池(硬占用,无论是否被使用,这部分物理内存不再参与系统全局分配)。

## 2. 快速开始

**环境要求**:Windows 10 1507+(x64),PowerShell 5.1 或 7+;Apply/Watch/Undo/Launch/Diagnose 需要管理员 PowerShell。

```powershell
# 0) 自检(任意平台可跑,验证脚本逻辑完整性)
.\MemoryHotPartition.ps1 -Mode SelfTest

# 1) 编辑你的分区配置(名字、容量、进程匹配规则)
notepad .\partitions.example.json

# 2) 生效:创建分区并硬占用物理页(交互确认)
.\MemoryHotPartition.ps1 -Mode Apply -Config .\partitions.example.json

# 3) 常驻守护:自动把新启动的匹配进程挂入分区(Ctrl+C 退出)
.\MemoryHotPartition.ps1 -Mode Watch -Config .\partitions.example.json

# 4) 随时查看系统/分区页链表状态
.\MemoryHotPartition.ps1 -Mode Status -Config .\partitions.example.json

# 5) 撤销:把物理页归还系统
.\MemoryHotPartition.ps1 -Mode Undo -Config .\partitions.example.json -Force

# 6) 出生挂入(挂入被拒错误 50 时的可靠通道):由脚本创建目标程序,挂入分区后才放行
.\MemoryHotPartition.ps1 -Mode Launch -Config .\partitions.example.json `
    -LaunchTargetPath 'D:\Games\cyberpunk2077\bin\x64\Cyberpunk2077.exe' -LaunchPartitionName Game

# 7) 环境探针 + 五臂对照实验:定位挂入失败(错误 50)根因(环境/分区绑定/绑定顺序/创建时刻);或只读探测某个已运行进程的 Job 归属
.\MemoryHotPartition.ps1 -Mode Diagnose -Config .\partitions.example.json
.\MemoryHotPartition.ps1 -Mode Diagnose -Config .\partitions.example.json -DiagnoseTargetPid 9984
```

计划任务示例(开机后先行 Apply,无人值守加 `-Force`):

```powershell
$act = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Tools\MemoryHotPartition.ps1 -Mode Apply -Config C:\Tools\partitions.json -Force'
$trg = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'MemoryHotPartition-Apply' -Action $act -Trigger $trg -RunLevel Highest -User SYSTEM
```

## 3. 八种运行模式

| 模式 | 作用 | 需管理员 | 触碰内核 API |
|---|---|---|---|
| `Apply` | 创建/复用分区 → 硬占用移页 → 创建分区承载 Job → 拉起锚定进程 → 保存状态 | 是 | 是 |
| `Keep` | **内部模式**:锚定进程本体,持有全部分区/Job 句柄;由 Apply 自动拉起,勿手动运行 | 是 | 是(打开句柄) |
| `Watch` | 常驻轮询新进程,匹配规则即挂入 Apply 创建的承载 Job;失败时实测 Job 归属并按错误码分流报因(Fix #10/#11) | 是 | 是 |
| `Launch` | 出生挂入:CREATE_SUSPENDED 创建目标程序 → 挂入承载 Job → 恢复运行(Hyper-V/WSL 同款通道;Assign 被拒(错误 50)时自动切换 JOB_LIST 创建时刻收编后备,Fix #14) | 是 | 是 |
| `Diagnose` | 环境探针(父链 Job 继承)+ 五臂对照实验(出生挂入/重复挂入/普通 Job 对照/先收编后绑定反序/创建时刻入 Job)输出结论矩阵;`-DiagnoseTargetPid` 只读探测指定进程的 Job 归属 | 是 | 是(只创建/终止自己派生的 cmd 实验体) |
| `Status` | 锚定进程健康度 + 只读查询系统分区与各分区页链表统计 | 否 | 是(只读) |
| `Undo` | 把子分区物理页归还系统分区 → 停止锚定进程(空分区随之销毁) | 是 | 是 |
| `SelfTest` | 80 项纯逻辑单元测试 | 否 | **否** |

- Apply 后重复运行:分区对象为命名内核对象,重复 Apply 会复用并只补足容量差额,不会重复划页;旧锚定进程先被终止,由新锚定接管。
- Watch 捕获不到 Apply 启动前的既有进程(见第 6 节);它只处理"启动晚于 Watch"的新实例。
- Watch 的挂入是**事后挂入**:若目标进程先被其他 Job(启动器/容器/NSudo 等)收编,承载 Job 无法与之形成有效 Job 层级,Assign 报错误 50(`ERROR_NOT_SUPPORTED`)——脚本会实测 Job 归属并在警告里给出根因与对策;根治办法是 `-Mode Launch` 出生挂入(不依赖事后通道,先到先得)。
- Launch 挂入成功后即关闭句柄退出:Job 关联持续到进程退出(MSDN:job 在最后一个句柄关闭且所有被收编进程退出后才销毁),脚本退出不影响分区归属。
- 状态文件:`%ProgramData%\MemoryHotPartition\state.json`;锚定握手:`keep.json`;锚定日志:`keep.log`(同目录)。删除 state.json 后 Undo 仍可按配置文件里的分区名工作。

## 4. 配置文件说明

```jsonc
{
  "Safety": {
    "MinSystemAvailableMB": 512,     // 移页守卫:系统可用内存低于此值立即中止
    "MaxSystemReservePercent": 60,   // 所有分区总量不得超过物理内存的此百分比
    "MoveBatchPages": 16384          // 每批移页量(页,16384 页=64MB)
  },
  "Partitions": [
    {
      "Name": "Game",                // 分区名(用于命名内核对象与状态记录)
      "ReserveMB": 2048,             // 硬占用的物理内存量(MB,最小 16)
      "Rules": [
        { "Match": "ProcessName", "Pattern": "cyberpunk*" },
        { "Match": "Path", "Pattern": "D:\\Games\\*" },
        { "Match": "CommandLine", "Pattern": "*--vm-partition*" }
      ]
    }
  ]
}
```

- `Match` 三种类型:`ProcessName`(进程名,不含路径)/ `Path`(完整映像路径)/ `CommandLine`(命令行,Watch/Apply 轮询时为空,预留给扩展)。
- 通配符为 PowerShell `-like` 语法(`*` 任意字符,`?` 单字符),忽略大小写;`Pattern` 不能为空。
- `ReserveMB` 校验:正数、≥16MB、分区总量 ≤ 物理内存 × `MaxSystemReservePercent`%。
- 校验在 Apply/Watch/Status/Undo 一切模式的最前面执行,非法配置直接退出并列出全部错误。

## 5. 宣传文案 ↔ 真实 API 对照表

这是本脚本最核心的工程依据 —— 宣传文案描述的每个能力,在 Windows 内核里都有一个真实存在的接口;文案用的名字是早期(1511 时代)逆向社区的称呼,与今天的内核导出名不同。脚本按"新名优先、老名回退"双路径实现,兼容 1507 至今所有 build。

| 文案要素 | 早期名字(1511 时代逆向) | 现代真实内核接口(Win10 1507 起) | 本脚本用法 |
|---|---|---|---|
| "创建内存分区/独立管理区" | `NtCreateMemoryPartition`(4 参) | `NtCreatePartition`(5 参,第 5 参 `PreferredNode`) | `New-MhpPartition`:先现代名后老名,`PreferredNode=0` |
| "热分区/热添加管理" | `NtManageHotAddMemory`(3 参) | `NtManagePartition`(5 参:Target,Source,Class,Buffer,Len) | 查询/移页统一走 `SafeManage` 自动回退 |
| "划出 100MB 硬占用" | `SystemMemoryPartitionMemoryMoveInformation`(类 2) | `SystemMemoryPartitionMoveMemory`(类 1)+ `MEMORY_PARTITION_TRANSFER_INFORMATION` | `Move-MhpPagesToPartition`:Target=子分区,Source=系统分区伪句柄(-2) |
| "各分区自己的 Free/Zeroed/Standby/Modified 链表" | `MEMORY_PARTITION_INFORMATION` | 类 0 + `MEMORY_PARTITION_CONFIGURATION_INFORMATION`(240 字节) | `Get-MhpPartitionStats`,输出 Zeroed/Free/Standby/Committed 等 KB 统计 |
| "页面优先级管理 Standby" | — | `StandbyPageCountByPriority[0..7]` + `RepurposedPagesByPriority[8]`(Win10 1703+) | Status 模式按优先级逐项输出 |
| "进程进分区" | `ProcessMemoryPartition=76`(仅 1507/1511/1607) | `JobObjectMemoryPartitionInformation=43`(`JOBOBJECT_MEMORY_PARTITION_INFORMATION{PartitionId}`,Win10 1703+) | `Set-MhpJobPartition` 双格式自适应(先 PartitionId 后句柄值) |
| "内存资源控制" | 类 0–7 的信息类组 | 现代 `PARTITION_INFORMATION_CLASS`(0–15,新增 LargePages/DedicatedMemory/Thresholds 等) | 脚本只用稳定前三类(0/1/5) |

> 注:文案中的 kernel32 导出 `CreateMemoryPartition`/`OpenMemoryPartition`/`GetMemoryPartitionNumber`/`DestroyMemoryPartition`/`MapMemoryToMemoryPartition` 确实自 build 10586 起存在于 kernel32 导出表(Geoff Chappell 的导出研究),但全网没有任何公开代码使用它们,也没有文档说明其 ABI;本脚本不依赖这组包装,直接走 ntdll。

**为什么名字变了**:这组 API 属于 Windows 10 内核为 Hyper-V 动态内存分区/Silicon-Managed Memory 引入的底层机制,从未公开文档化;不同时期的逆向项目(PHNT 老版、j00ru syscall 表、NtRays、diversenok 的 NtUtilsLibrary)记录的名字不同,信息类编号也曾在 RS1/RS2 之间重排。脚本依据多方交叉验证取最可靠组合(见附录 A)。

## 6. 接口现实与重要限制

**(1) 事后挂入受 Job 嵌套规则约束 —— 这是内核接口决定的,不是脚本偷懒。**

现代 Windows(1703+)把进程挂入分区的公开通道是 Job 对象(类 43)。Assign 的前提(MSDN)是:进程未属于任何 Job,或目标 Job 能与之形成**有效嵌套层级**(且双方不得设 UI 限制)。实测(build 19044)事后挂入已运行的匹配进程报错误 50(`ERROR_NOT_SUPPORTED`,"不支持该请求"),两个候选根因:目标进程先被其他 Job(启动器/容器/NSudo)收编,或该内核不允许绑定分区的 Job 被事后挂入/嵌套。Hyper-V/WSL 采用的正是"创建时刻进 Job"模式。因此:

- 本脚本 Watch 模式只捕获**新启动**的进程;Apply 时已在运行的游戏/浏览器会被列出并提示重启。
- Watch 挂入失败时:脚本自动实测目标进程的 Job 归属(`IsProcessInJob`)并按错误码分流报因;根治用 `-Mode Launch` 出生挂入(由脚本 CREATE_SUSPENDED 创建目标程序→挂入→恢复,不存在事后竞态)。
- 拿不准时跑 `-Mode Diagnose` 环境探针 + 五臂对照实验,直接输出根因结论(详见第 3 节模式表)。

**(2) 76 号信息类的版本陷阱。**

`ProcessMemoryPartition=76` 只在 1507/1511/1607 有效;1703 起该编号被 `ProcessEnergyValues` 占用。对现代系统盲目写 76 号等于向内核写未知信息类,轻则报错重则蓝屏。本脚本按 build 严格选择通道(`Select-MhpAttachChannel`),绝不越界。

**(3) Modified 页链表不在公开查询结构中。**

`MEMORY_PARTITION_CONFIGURATION_INFORMATION` 没有 ModifiedPages 字段(该链表由内核内部管理);文案提到的 "Modified" 只能间接体现为 CommittedPages/CommitLimit 统计。Status 输出以实际可查字段为准。

**(4) Undo 不删除分区对象。**

分区是命名内核对象;Undo 把物理页全部归还后,对象留作空池(0 页),无任何资源占用,随锚定进程退出而销毁,重启后自然消失。重复 Apply 会复用同名对象(注意:部分内核构建可能不把分区名注册进对象命名空间,跨进程访问以句柄接力为准,见第 7 节)。

**(5) 移页是"硬占用"。**

被划入子分区的物理页立即从系统全局可用内存中消失(资源管理器"可用内存"会下降),这正是文案宣称的效果;Undo 后恢复。请用 `Status` 确认系统可用内存仍高于守卫下限再继续使用。

## 7. 对象生命周期与锚定进程(句柄接力架构)

**关键事实 1:内核对象随最后一个句柄关闭而销毁——"有名字"不能让它常驻。**

**关键事实 2:实测(build 19044)显示,在句柄仍被持有时,按名字打开分区也可能失败(0xC0000034)——即该构建的 NtCreatePartition 可能根本不把分区名注册进对象命名空间。**两种情形在日志里表现相同,现有实测证据无法判别;因此本脚本**不依赖命名通道作为分区存活的基础**,仅把它当作"可用时的捷径"。

因此分区的存活完全建立在**句柄接力(DuplicateHandle)**之上:

- **Apply 全程持有句柄**:创建分区→移页→建 Job,句柄都不关;收集进交接列表。
- **Apply 拉起锚定子进程**(`-Mode Keep`,同脚本自身,继承管理员令牌),然后**把每个分区/Job 句柄 DuplicateHandle 进子进程**,写入"交接单"`keep-handoff.json`(ForPid=Apply 的 PID + ChildPid=子进程 PID + 子进程侧句柄值;ChildPid 是归属校验:锚定只认开给自己的单,上一轮残留旧单会被忽略)。
- **锚定子进程读交接单**(校验 ChildPid 匹配自己后)**直接持有**交接句柄——它们已由 DuplicateHandle 复制进自己的句柄表,随即**用真实分区统计查询验证句柄有效**,然后写 `keep.json`(PID + HandleOwnerPid + 句柄值 + 验证结果)、删交接单。
- **Apply 用 `Wait-MhpKeepReady` 轮询到就绪**,才关闭自己的句柄、报"Apply 完成"。从分区创建到锚定就绪,**任何瞬间都至少有一个进程持有句柄,零真空**。
- **Status/Undo/Watch 的访问通道**:优先按名字打开;失败则从活锚定进程借句柄(按 keep.json 的 HandleOwnerPid 作 DuplicateHandle 源)。锚定进程存活 = 分区可达,与命名注册与否无关。
- **Apply 内置命名打开自检探针**(每分区):句柄仍持有时按名重开一次,结果记入 state(`Probe: NameOpenOk/NameOpenFail`)。你的机器跑一次 Apply,Status 就会告诉你该内核属于哪种情形——这是判别两种假设的直接证据。

**锚定进程的退出通道**(任意一种都导致分区销毁、物理页自动归还系统分区,等价于"紧急释放开关"):

1. `Undo` 归还页后主动 `Stop-Process`;
2. 用户或第三方直接结束该进程(任务管理器可见,进程名为 powershell/pwsh,命令行含 `-Mode Keep`);
3. 机器重启/关机;
4. 删除 `keep.json`(锚定进程每 30 秒检查,发现即自动退出释放)。

其他要点:健康检查按 PID + 进程名双重探活(防 PID 复用误报);重复 Apply 先停旧锚定再重建;`keep.log` 记录协议每一步(等单/收单/验证/就绪),排查握手失败先看它。代价:锚定进程常驻约 20-40 MB(一个空闲 PowerShell);被杀即释放全部分区——这正是它的安全价值,不要给锚定进程加"拒绝结束"保护,那会关掉紧急释放通道。

## 8. 安全性设计

- **管理员 + 特权**:Apply/Watch/Undo 强制管理员;脚本尝试启用 `SeLockMemoryPrivilege`(`NtCreatePartition` 依赖它,diversenok 标注 `rpAlways`)、`SeIncreaseQuotaPrivilege`、`SeDebugPrivilege`。
- **移页守卫**:每批移页前查询系统分区可用页,低于 `MinSystemAvailableMB` 立即中止(已移入页保留,可 Undo)。
- **总量上限**:所有分区 ReserveMB 之和受 `MaxSystemReservePercent`(默认 60%,校验上限 90%)约束。
- **分批移页**:默认每批 16384 页(64MB),避免一次性大转移引发瞬时内存压力。
- **无确认不执行**:Apply/Undo 默认 ShouldProcess 交互确认,`-Force` 跳过(计划任务用)。
- **不杀进程**:即使 `-KillJobs` 也只提示,不自动终止进程。
- **可逆**:所有操作记录在 state.json;Undo 一键归还。
- **只读模式**:Status 不改任何状态。

## 9. 故障排查

| 现象 | 原因与处理 |
|---|---|
| `创建分区失败: 0xC0000061` | 特权不足:确认管理员身份;组策略里 `SeLockMemoryPrivilege`(锁定内存页)需要授予 Administrators(默认已授予) |
| `移页失败 ... 0xC000009A` | 系统可用内存不足:守卫已拦下部分批次;先 Undo 或调低 ReserveMB |
| `SetInformationJobObject(43) 两种缓冲格式均失败` | 系统 build < 1703(该类 1703 引入)或权限问题;确认 build 号 |
| Watch 报 `进程可能已属于其他 Job` | 目标进程启动时被别的 Job 收编(如启动器/杀软);无解,属内核限制 |
| `打开分区失败: 0xC0000034` | 分区对象已销毁:锚定进程未运行(Status 里看健康度)、未 Apply 过、或机器重启过。重新 Apply |
| `锚定进程异常退出` / `等待锚定进程就绪超时` | Apply 末尾拉起的锚定子进程没起来或没握手;看 `%ProgramData%\MemoryHotPartition\keep.log`,常见原因是防病毒拦截 powershell 子进程或脚本路径不可访问 |
| Status 显示 `未运行或无记录:分区与承载 Job 已(或即将)销毁` | 锚定进程不在了,分区随之销毁;重新 Apply 重建 |
| Status 显示 `N/A(老系统布局)` | 1507/1511/1607 的查询结构无 PartitionId 字段,属正常 |
| 配置校验失败 | 按输出逐条修正;`ReserveMB` 至少 16MB |

## 附录 A:API 依据与交叉验证信源

脚本中每个原生调用的签名与常量都经过以下独立信源交叉验证(访问于 2026-12-13):

1. **j00ru 系统调用表**(x64):确认 `NtCreatePartition`/`NtOpenPartition`/`NtManagePartition` 自 Windows 10 1507(build 10240)起存在于每个 build 的 ntdll,名字从未变更。https://j00ru.vux.sg/syscalls/nt/64/
2. **微软 WDK 官方文档**:`NtManagePartition` 收录于 wdm.h 文档(Server 2022 起),签名(TargetHandle, SourceHandle, Class, Buffer, Length)与本脚本一致。https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-ntmanagepartition
3. **PHNT(System Informer 逆向头文件)**:`PARTITION_INFORMATION_CLASS`、`MEMORY_PARTITION_*` 结构、`MEMORY_PARTITION_QUERY_ACCESS/MODIFY_ACCESS`、伪句柄 `MEMORY_CURRENT_PARTITION_HANDLE(-1)`/`MEMORY_SYSTEM_PARTITION_HANDLE(-2)`。https://github.com/winsiderss/systeminformer/blob/master/phnt/include/ntmmapi.h
4. **NtRays(反汇编 ntdll stub 自动生成的调用表)**:确认 `NtCreatePartition` 实为 5 参(第 5 参 `ULONG PreferredNode`)—— PHNT 老版 4 参声明缺末参;diversenok/NtUtilsLibrary 与 CobaltWhispers 的 syscall 表同样记录 5 参。https://github.com/can1357/NtRays
5. **diversenok/NtUtilsLibrary**:`NtCreatePartition` 标注 `[RequiredPrivilege(SE_LOCK_MEMORY_PRIVILEGE, rpAlways)]`;`JobObjectMemoryPartitionInformation=43` 自 Win10 RS2(1703)。https://github.com/diversenok/NtUtilsLibrary
6. **ntdoc.m417z.com**(m417z,System Informer 维护者):`MEMORY_PARTITION_CONFIGURATION_INFORMATION` 布局与版本注记;PROCESSINFOCLASS 现代枚举(76 = `ProcessEnergyValues`)。https://ntdoc.m417z.com/
7. **Geoff Chappell 的 kernel32 导出研究**:kernel32 自 10586 起导出 `CreateMemoryPartition` 等包装(本脚本未依赖)。https://www.geoffchappell.com/studies/windows/km/ntoskrnl/api/mm/partition/index.htm
8. **MS-ERREF**:`STATUS_OBJECT_NAME_NOT_FOUND=0xC0000034`、`STATUS_OBJECT_NAME_COLLISION=0xC0000035` 等 NTSTATUS 值。https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/
9. **MSDN AssignProcessToJobObject**:进程已在 Job 中时,hJob 必须为空或处于该进程所属的嵌套 Job 层级中,且不得设置 UI 限制;Windows 8 起才支持嵌套。https://learn.microsoft.com/en-us/windows/win32/api/jobapi2/nf-jobapi2-assignprocesstojobobject
10. **MSDN Nested Jobs**:层级必须"先根后子"地形成;"随机顺序挂入会在某刻让子 Job 含父 Job 没有的进程,嵌套不允许,Assign 将失败"。https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs
11. **MSDN Job Objects**:job 在最后一个句柄关闭且所有被收编进程退出后才销毁(无 KILL_ON_CLOSE 时);子进程默认继承 Job;`IsProcessInJob` 用于判定归属。https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects

脚本本身的验证记录:

- PowerShell 语法解析:0 错误(pwsh 7.4.6 Parser);
- SelfTest:93/93 通过(pwsh 7.4.6 / Linux,纯逻辑层;含 UIntPtr 封送换算链、IntPtr 句柄值转换(Fix #8 用户崩溃原值 84)、交接单 ChildPid 归属校验(Fix #9)、挂入失败诊断文案分流与 Diagnose 结论矩阵(Fix #10/#11)、出生挂入语境文案分流与四臂结论矩阵(Fix #13)、五臂结论矩阵 JobListOk 分支(Fix #14)、交接单 IntPtr 入参往返回归用例);
- 内嵌 C#:Roslyn 编译 0 错误 0 警告,结构体大小 240/16/8/48/16 字节、关键字段偏移(PartitionId@232、StandbyPages@80、TotalNumberOfPages@48)与逆向布局一致;
- 原生层链路测试(9/9 通过):StrictMode 首次加载、同会话二次加载幂等、方括号类型字面量静态访问、结构体封送大小、OBJECT_ATTRIBUTES 构造、特权调用路径、**真实封送回读 UIntPtr → KB/MB 换算**(用户崩溃链路的完整复现)、**STARTUPINFOW=104/PROCESS_INFORMATION=24 字节**(Fix #11 出生挂入通道的 CreateProcessW 封送布局)、**CreateProcessW 三字符串槽位 IntPtr 化回归锁**(Fix #12,反射断言 lpApplicationName/lpCommandLine/lpCurrentDirectory 为 IntPtr,并实证打印 PowerShell `$null → string` 参数实收空串);
- 句柄交接协议测试(keep-lifecycle E2E,5/5 通过):拉起子进程→父进程写交接单(带 ChildPid)→子进程按 ChildPid 归属收单、直接持有、写 keep.json 就绪(含 HandleOwnerPid)→父进程 Wait-MhpKeepReady 确认→负载(PID+HandleOwnerPid+句柄值)往返校验→交接单用后即删→keep.json 删除即退出的完整链路;SelfTest 内另有交接单协议 8 用例(真路径读写/ChildPid 缺失拒绝/IntPtr 句柄值入参往返/句柄 0 拒绝/缺名拒绝/损坏 JSON 容错)。

已修复的实际运行问题(Windows 实测反馈):

1. StrictMode 崩溃:`$script:MhpNativeLoaded` 标志在读取前未初始化,`Set-StrictMode -Version 2.0` 下第一次进入 `Import-MhpNative` 即抛 `VariableIsUndefined`,Apply 在 build 检测后立即中止。修复:改用 `'Mhp.Native.PartitionNative' -as [type]` 类型探测,天然幂等(同会话重跑脚本也不会再触发 Add-Type"类型已存在"错误),不再依赖易失的脚本级布尔标志。
2. C# 类型可见性:内嵌 C# 类型原声明为 `internal`,对 PowerShell 类型解析器不可见——`[Mhp.Native.PartitionAccess]::ALL_ACCESS` 等全部 17 个类型的静态访问都会抛 `Unable to find type`。修复:全部改为 `public`。
3. StrictMode 属性守卫:配置省略 `Rules` 键、查询结果无 `StandbyByPriority` 字段(老系统布局)等场景下的动态属性读取补充 `PSObject.Properties[...]` 探测,消除 `PropertyNotFound` 隐患。
4. 进程访问权:`AssignProcessToJobObject` 的进程句柄按 MSDN 要求补齐 `PROCESS_TERMINATE` 访问权(原只申请 `PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION`,部分系统上会拒绝挂载)。
5. UIntPtr 数值直转崩溃(报错"无法将 System.UIntPtr 值转换为 System.Double"):`Get-MhpPartitionStats` 将 `QueryConfiguration` 返回的 `ULONG_PTR` 字段(结构体内必须为 `System.UIntPtr`)直接 `[double]`/`[uint64]` 强转,而 PowerShell 5.1/7 均不支持该转换,首次分区统计查询即中止。修复:新增 `ConvertTo-MhpU64` 统一经 `.ToUInt64()` 方法调用取值(编译期绑定,全版本一致),统计构造、优先级数组两处消费点全覆盖,并加入 SelfTest 回归(以用户机器真实页数 8344623 为样本)。
6. **分区 Apply 后立即消失(0xC0000034,Fix #6)**:命名内核对象随最后一个句柄关闭而销毁——Apply 的 PowerShell 进程退出时释放了它持有的唯一分区/Job 句柄,分区随即销毁,已移入的物理页被内核自动归还系统分区。修复:Apply 结束时拉起隐藏的锚定进程(`-Mode Keep`)持有全部句柄。
7. **锚定进程按名打开分区失败(0xC0000034,Fix #7)**:Fix #6 的锚定实现有两条腿都断:一是 Apply 在拉起锚定子进程**之前**就关闭了自己的分区句柄(时序缺口,对象可能在子进程按名打开前就销毁);二是实测(build 19044,keep.log 证据)显示该内核在句柄仍持有时按名打开同样失败——当时两假设无法判别(Fix #8 的运行已在用户机器上判别:**分区名确实注册**,假设二不成立;按名打开失败另有原因,故接力通道仍为主通道)。修复:改为 **DuplicateHandle 句柄接力**——Apply 全程持有句柄,拉起子进程后把句柄直接复制进去,子进程持有交接句柄、真实验证、写 keep.json 就绪(方向语义在 Fix #9 修正),Apply 看到就绪才收尾;全程零句柄真空,**不依赖任何名字通道**。Status/Undo/Watch 同步接入"从锚定借句柄"回退;Apply 增加每分区命名打开自检探针(记入 state)。交接协议(keep-handoff.json)全部函数化并纳入 SelfTest/E2E。
8. **Apply 交接阶段类型转换崩溃(Fix #8,报错"无法将 System.IntPtr 类型的 84 值转换为 System.UInt64")**:Fix #7 的接力实现在两侧各埋了一颗同源地雷——Apply 侧 `Start-MhpKeepProcess` 把 `DuplicateHandle` 返回的子进程句柄(`IntPtr`,实测值 84)直接 `[uint64]` 强转写入交接单,Keep 侧 `Invoke-MhpKeep` 把借回的本地句柄(`IntPtr`)同样直转写 keep.json;PowerShell 5.1/7 均不支持 IntPtr→UInt64 直转,Apply 在"准备句柄交接"处即崩。本次运行同时证实了两件事:**分区名已注册**(命名打开自检成功,Fix #7 的假设二被判别为假,该内核注册分区名),以及接力协议前半程(拉子进程→复制句柄→写交接单)工作正常。修复:`ConvertTo-MhpU64` 增加 IntPtr 分支——注意 **`IntPtr` 只有 `ToInt64()`**(`ToUInt64()` 是 `UIntPtr` 的方法,不存在),经 `[uint64]$Value.ToInt64()` 编译期绑定取值;Apply/Keep 两侧 4 处直转全部替换,交接单构建、keep.json 负载、锚定日志格式化全覆盖。SelfTest 新增 6 条回归:IntPtr(84,用户崩溃原值)/IntPtr.Zero/大句柄值/Int64(JSON 往返型)→ uint64、交接单 IntPtr 入参写入+读回往返。
9. **锚定进程验证句柄失败 0xC0000004(Fix #9,keep.log:"验证句柄时分区统计查询失败:Game:查询分区统计失败:0xC0000004")**:Fix #7/#8 的接力协议有一个**方向性错误**——`Start-MhpKeepProcess` 用 DuplicateHandle 把句柄复制进子进程,交接单里记录的值**只对子进程自己的句柄表有效**;但 `Invoke-MhpKeep` 却把这些值当成 Apply 表里的句柄,又对 Apply 的 PID 反向 DuplicateHandle"借"了一遍——实际从 Apply 表的同槽位复制出某个无关对象,对它查分区统计自然 0xC0000004。验证机制(先真查一次统计才认锚定)正确地拦住了错误,没有静默锚定错误对象。为什么 E2E 没抓住:Linux 上没有 DuplicateHandle,反向借用那步在测试里从未真正执行,假句柄值"借"进来都是假值,验证只查了 JSON 数字本身。修复:锚定进程**直接持有**交接句柄(它们已在自己表里,`[IntPtr]::new([int64]值)` 即有效句柄),彻底删掉反向借用;交接单增加 **ChildPid 归属校验**(锚定只认开给自己的单,旧残留单忽略重等);keep.json 增加 **HandleOwnerPid** 字段(句柄属于锚定进程表,Status/Undo/Watch 借用时按它取 DuplicateHandle 源,不再假设是 Apply);`Get-MhpAnchorHandles` 同步改用 HandleOwnerPid(缺字段的旧记录退回 Pid,向后兼容)。SelfTest 新增 ChildPid 校验用例(缺 ChildPid 拒绝/往返含 ChildPid),E2E 子进程同步接入归属断言与 HandleOwnerPid 负载校验。
10. **Watch 挂入失败且无诊断信息(Fix #10,警告"挂入失败(进程可能已属于其他 Job):Enable (PID 9984)",系统性 0/2)**:两个叠加问题。其一,`Invoke-MhpWatch` 是四个特权模式中唯一漏调 `Enable-MhpPrivileges` 的(Apply/Keep/Undo 都有)——挂入需要 `OpenProcess(SET_QUOTA|TERMINATE)`,对受保护进程、其他会话/账户的进程或更高完整性的进程,没有 SeDebugPrivilege 的管理员令牌也会被拒,正是 0/2 系统性失败的模式。其二,`Attach-MhpProcessToJob` 把两个失败点(OpenProcess 拒绝/AssignProcessToJobObject 拒绝)全部塌缩成裸 `$false`,Watch 只能打印硬编码猜测"可能已属于其他 Job",真实错误码全部丢失——而 Windows 8+ 已支持嵌套 Job,"已被其他 Job 收编"在 19044 上其实并不常见,猜测误导排查。修复:Watch 启动即启用特权(与 Apply 同款横幅);Attach 返回结构化 `@{Ok;Stage;Error}`(Stage 区分 OpenProcess/Assign,Error 为真实 Win32 错误码);新增纯函数 `Get-MhpAttachFailureMessage` 按阶段生成可行动文案(OpenProcess 阶段提示权限/SeDebugPrivilege,Assign 阶段提示 Job 收编可能),Watch 循环调用。SelfTest 新增 3 用例(文案分流/不猜 Job/可定位性)。
11. **挂入失败根因浮出:错误 50 = ERROR_NOT_SUPPORTED,内核拒绝 Job 嵌套层级(Fix #11,实测"AssignProcessToJobObject(Enable, PID 10476):不支持该请求",特权横幅已确认 SeDebugPrivilege 生效)**:Fix #10 的结构化错误码立刻见效——失败点稳定在 Assign 阶段,错误码 50,与权限无关。对照 MSDN 三页文档(AssignProcessToJobObject/Nested Jobs/Job Objects)定位语义:进程已在 Job 中时,目标 Job 必须能与之形成**有效嵌套层级**(且双方不得设 UI 限制);承载 Job 绑定了 `JobObjectMemoryPartitionInformation`(class 43),极可能因此不可被事后嵌套,或目标进程先被启动器/容器收编——两假设须实测判别。修复(三层):
    - **Watch 内联探针**:Assign 失败时立即 `IsProcessInJob` 实测目标归属,警告按"已在 Job(→Launch 对策)/不在 Job(→该 build 不支持事后挂入)/探测不可用(→Diagnose)"三路分流;
    - **`-Mode Diagnose` 三臂对照实验**:臂 1 出生挂入(SUSPENDED→Assign→Resume,失败=分区挂入通道在该内核不可用)、臂 2 同 Job 重复挂入(MSDN 预期应成功,失败="已在 Job 中"即被拒)、臂 3 普通 Job 嵌套承载 Job(成功=嵌套机制正常、根因是目标被别人收编;失败=分区 Job 不可嵌套);结论矩阵函数化(LaunchOk/ReassignOk/NestedOk → 五种结论);`-DiagnoseTargetPid <PID>` 提供只读探测臂(不动用户进程);实验体只用自己派生的 cmd,结束即终止清场;
    - **`-Mode Launch` 出生挂入通道**:CREATE_SUSPENDED 创建目标程序→挂入承载 Job→ResumeThread,Hyper-V/WSL 同款"创建时刻进 Job";不存在事后竞态,失败(挂起态零副作用)即 TerminateProcess 清场;成功后句柄即关,Job 关联持续到进程退出(MSDN:job 在最后一个句柄关闭且所有被收编进程退出后才销毁)。
    基础设施:新原语 `Add-MhpProcessHandleToJob`(句柄版挂入,Launch/Diagnose/Attach 共用)、`Start-MhpChildProcess`(SUSPENDED 创建)、`Test-MhpProcessInAnyJob`(只读探测,失败返回 $null 与"不在 Job"区分)、`Open-MhpCarrierJobHandle`(命名开 Job 收敛单点);C# 补 `IsProcessInJob/CreateProcessW/ResumeThread/TerminateProcess/WaitForSingleObject` 与 `STARTUPINFOW/PROCESS_INFORMATION`(x64 104/24 字节,原生层测试断言)。SelfTest 文案用例重写为 7 条 + 结论矩阵 6 条(80/80)。**错误 50 的两个候选根因(承载 Job 不可嵌套 vs 目标先被收编)已由 Diagnose 模式给出判别路径,等用户实测结论。**
12. **Diagnose/Launch 全部在 CreateProcessW 处报"文件名、目录名或卷标语法不正确"(Fix #12,实测 Diagnose 臂 1 与 Launch 双双同错 123,Apply/Status 正常、锚定进程照常拉起)**:命令行、STARTUPINFO 布局逐项核验无嫌疑(引号为 ASCII、cb=104、flags=0x14、签名次序正确),真凶是 **PowerShell 方法绑定器的静默改写**——给 .NET 方法的 `string` 参数传 `$null`,会被悄悄换成空串 `""`(这正是 .NET Framework 专门造 `NullString::Value` 的原因,pwsh 7 下该类型已不存在;实测探针:`Echo($null)` 实收 `""`)。于是 `Start-MhpChildProcess` 的 `lpApplicationName` 到达内核时是 `L""` 而非 NULL,内核把空串当"可执行路径"做路径转换,失败 → **ERROR_INVALID_NAME(123)**,与目标是什么毫无关系(cmd 与 Enable.exe 双双中招);`lpCurrentDirectory` 同样被换成 `""`,是第二处同源雷。旁证:同一会话用 `Start-Process`(ShellExecute 通道,不经 P/Invoke)拉起的锚定进程一切正常。修复(两点,一并消除潜伏雷):C# 声明中 `lpApplicationName/lpCommandLine/lpCurrentDirectory` 三槽位改 **IntPtr**,调用方传真 NULL 传 `[IntPtr]::Zero`——彻底绕开 `$null→""` 改写,PS 5.1/7 全版本一致;`lpCommandLine` 改经 `StringToHGlobalUni` 的 **HGlobal 可写副本**(try/finally 释放)——MSDN 明言 CreateProcessW 可原地改写该缓冲区,原来钉住的只读托管 string 有堆损坏风险,顺带修复。原生层测试新增 [9] 回归锁:反射断言三槽位必须是 IntPtr(防止将来改回 string 复发),并实测打印 `$null→string` 实收值作佐证。
13. **Fix #12 修复后挂入失败后移到 AssignProcessToJobObject(50),但臂 1 失败即宣判"通道不可用"且 Launch 泄漏挂起进程(Fix #13,实测 Diagnose 臂 1 报"AssignProcessToJobObject(cmd(出生), PID 8268):不支持该请求",Launch 同错且 Enable.exe PID 6460 挂起残留)**:两个叠加缺陷。其一,**Diagnose 的臂 2/3 被臂 1 成功门控**——臂 1 失败的瞬间恰恰是最需要对照组的时刻,旧代码直接跳过全部对照并输出"该内核不可用"的过早结论;"Job 归属探测不可用"文案也是误导:Diagnose/Launch 路径根本没调过探测函数(那只是"未提供探测"的默认分支)。其二,**Launch 失败路径只关句柄不清场**——挂起态目标进程(零用户代码执行,但进程对象活着)被永久泄漏(PID 6460 实证;Diagnose 一直有清场,Launch 没有)。修复(四层):
    - **环境探针**:实验前实测本脚本进程是否已在 Job 中(父链被 NSudo/启动器/容器收编时,挂起态子进程出生即继承,任何 Assign 都要过嵌套关——错误 50 的环境性来源);臂 1 创建子进程后立即实测其出生态归属,两条证据都进文案;
    - **臂 3 解除门控**:臂 1 成功时测"普通 Job 能否嵌套承载 Job";臂 1 失败时(子进程仍挂起、未被收编)变成**环境对照**——普通空 Job 若也拒收,问题在父链/嵌套而非分区;
    - **新增臂 4(顺序实验)**:Apply 的顺序是"建 Job→绑 class 43→挂进程";臂 4 反序——普通空 Job 先收编挂起子进程→成功后再 `SetInformationJobObject(43)` 绑分区→恢复→查分区 Committed 增量。两步全绿 = 通道没死只是顺序反了(下一步改 Apply/Launch/Watch 顺序即通);绑定被拒 = class 43 无论顺序都收不了(通道真不可用)。公开信源(PHNT/secret.club/NtUtilsLibrary)均无 class 43 的 Assign 语义记载,此臂是该语义的唯一实测路径;
    - **Launch 清场 + 出生语境文案**:失败路径 `TerminateProcess` 挂起目标进程再关句柄(补上文档早已承诺的清场),`ResumeThread` 返回值检查;`Get-MhpAttachFailureMessage` 新增 `-BirthAttach` 分支——出生挂入语境下的错误 50 不再循环建议"改用 -Mode Launch",按出生态探测结果指向"换干净控制台"或"跑 Diagnose 臂 4"。
    结论矩阵扩为四臂 + 两探针(LaunchOk/ReassignOk/NestedOk/SelfInJob/BornInJob/BindOk/CommittedDeltaKB),SelfTest 新增 10 用例(文案 3 + 矩阵 7,89/89)。**臂 1 失败 + 臂 3 成功 + 臂 4 全绿 → 顺序根因(改顺序即通);臂 1+3 双失败 → 环境问题(换干净控制台)——两条判别路径就绪,等用户实测。**
14. **四臂实验实测宣判"Job43 通道在 19044 上不可用",但判别仍不完整(Fix #14,实测:环境探针=否、子进程出生不在任何 Job、臂 1 Assign 报 50、臂 3 普通空 Job 挂入成功、臂 4 反序绑定失败——PartitionId 格式报"句柄无效"(6)、句柄格式报 50)**:环境与 Job 机制都被排除,根因收敛为**class 43 绑定的 Job 拒收 Assign、已收编进程的 Job 拒绝再绑**(双向 50;顺带实证该 build 的 43 缓冲格式是句柄而非 PartitionId——"句柄无效"是把值 1 当句柄引用失败的错误)。至此只剩一条没测的路:**创建时刻直接进 Job,不经 AssignProcessToJobObject**——即 MSDN 文档化的 `PROC_THREAD_ATTRIBUTE_JOB_LIST`(UpdateProcThreadAttribute:"lpValue is a pointer to a list of job handles to be assigned to the child process",Windows 10+;WinSDK 枚举 13|INPUT=0x2000D)。修复(四层):
    - **C# 原生层**:`STARTUPINFOEXW`(x64=112=104+8,原生层测试断言)、`CreateProcessExt`(EntryPoint=CreateProcessW,lpStartupInfo 用 **IntPtr** 才能指向 STARTUPINFOEXW 缓冲——ref STARTUPINFOW 的 104 字节钉死布局在 cb=112 时会读到界外)、属性表三件套(`InitializeProcThreadAttributeList` 的 lpSize 必须 **ref UIntPtr**(SIZE_T)、`UpdateProcThreadAttribute` 的 Attribute/cbSize 必须 **UIntPtr**(DWORD_PTR/SIZE_T));复合函数 `CreateProcessInJobW` 把属性表的分配/填充/释放全部封在 C# 内(查大小→建表→写句柄数组→建 STARTUPINFOEXW→CreateProcessExt;MSDN 顺序:lpValue 必须存活到 DeleteProcThreadAttributeList 之后才 Free)——PS 侧零 P/Invoke 编排,彻底避开 Fix #12 的 `$null→""` 绑定器雷;原生层测试新增 [10] 回归锁(STARTUPINFOEXW=112/IntPtr 槽位/UIntPtr 大小/JOB_LIST=0x2000D/复合函数与 Delete 齐备);
    - **Diagnose 臂 5**:带 JOB_LIST 属性把挂起 cmd 直接创建进承载 Job(已绑 43)→ 断言 `IsProcessInJob(承载 Job)=True` → 恢复 → 分区 Committed 增量取证。结论矩阵加 `JobListOk` 维度:臂 1/4 全拒+臂 5 全绿 → "通道可用,Launch 已内置后备,直接跑";三条路全拒 → "通道在该内核不可用,发回臂 5 错误码";
    - **Launch 自动后备**:Assign 被拒且错误码恰为 50 时,自动终止首次挂起创建并改用 JOB_LIST 通道重建(创建时刻收编);成功以 `IsProcessInJob(承载 Job)=True` 为硬断言(断言不过=不恢复、终止清场),并附 3 秒分区 Committed 增量作统计证据;后备也失败则两通道错误链一并抛出并指向 Diagnose 臂 5;
    - **证据链补全**:`Set-MhpJobPartition` 不再静默双试,打印实际生效的缓冲格式(PartitionId vs 句柄值)。
    SelfTest 新增 5 用例(矩阵 JobListOk 分支)并修正 1 条(臂 4 未完成细分统一,93/93)。**该 build 的挂载通道预期 = JOB_LIST 创建时刻收编;Launch 现在直接就能走通(Assign 失败自动切换),等用户实测。**
15. **Fix #14 全链路实测成功(Fix #15,实测:Enable.exe 后备通道出生挂入,Committed 增 +2,092 KB;KeybMap.exe 同通道,增 +3,916 KB;Status 走势 Game 分区 Committed 0→2→6 MB 与两进程提交内存精确吻合,系统分区 Committed 仅日常波动)**:19044 内核的挂载语义就此定案——Assign 双向拒收(错误 50),**创建时刻收编(JOB_LIST)是唯一可用挂载通道**,Launch 已自动走通;归属硬断言(IsProcessInJob(承载 Job)=True)+ Launch 增量 + Status 账目三方互证,物理页隔离生效。边界:Watch 的事后挂入在该 build 永远不可用,**已在运行的进程想进分区只能经 Launch 重启**。顺带修正:Launch 后备触发时打印的"原因详情"文案仍停留在 Fix #13 时代(建议"跑臂 4 实测反序通道"——反序通道臂 4 已实测判死,后备通道也已自动接管,失败时该看的独立实验是臂 5);改为"创建时刻收编是该 build 唯一可用挂载通道,Launch 已自动切换此后备;独立取证跑 -Mode Diagnose 看臂 5",SelfTest 对应用例同步更新(93/93)。

> **免责声明**:该机制是 Windows 未公开接口,微软不保证跨版本兼容性。本脚本按"新名优先、老名回退、长度探测、版本门控"设计以最大化兼容,但请始终在测试环境验证后再用于生产,并保留 Undo 途径。
