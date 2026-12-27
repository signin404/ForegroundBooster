#Requires -Version 5.1
<#
.SYNOPSIS
    Windows 内存热分区管理脚本 —— 基于 Windows 10+ 原生(未公开)内存分区 API 的 PowerShell 封装。

.DESCRIPTION
    通过 ntdll 导出的 NtCreatePartition / NtOpenPartition / NtManagePartition(Windows 10 1507+ 内置;
    j00ru 系统调用表、PHNT、微软 WDK 文档交叉验证)从系统物理内存中划出独立的内存分区:
      (1) 物理内存隔离   —— NtCreatePartition 在系统分区之下创建子分区;
      (2) 独立页面管理   —— SystemMemoryPartitionInformation(类 0)返回分区自己的
                            Zeroed/Free/Standby 等页面统计;
      (3) 内存资源控制   —— SystemMemoryPartitionMoveMemory(类 1)把物理页从系统分区
                            移入子分区("硬占用"),分批执行并带系统可用内存守卫;
      (4) 页面优先级管理 —— StandbyPageCountByPriority[0..7](Win10 1703+);
      (5) 工作负载保障   —— 通过 JobObjectMemoryPartitionInformation(类 43,Win10 1703+)
                            把进程绑到分区,进程的物理页需求由该分区独立满足。

    规则模式(无全局模式):在 JSON 配置文件里选择分区、容量与进程匹配规则,手动运行脚本生效。

    与"内存限制"的区别:内存限制(Job/ProcessMemoryLimit)只给进程设定提交上限,不划出物理内存;
    内存分区是把物理页真正搬进独立资源池(硬占用,不管有没有被使用)。

    八种模式:
      Apply    按配置创建分区并划入物理页;结束时拉起"锚定进程"长期持有句柄
      Keep     内部模式:锚定进程本体(隐藏常驻;接收父进程 DuplicateHandle 复制进来的
               句柄并直接持有(句柄值已在自己的表里,Fix #9),是分区存活的唯一可靠
               通道;由 Apply 自动拉起,不需要手动运行)
      Watch    常驻轮询:发现匹配规则的新进程立即挂入分区承载 Job(Apply 之后运行);
               报错 50 时自动附 IsProcessInJob 实测结论(Fix #11)
      Launch   出生挂入:CREATE_SUSPENDED 创建目标进程→挂入承载 Job→恢复运行
               (Hyper-V/WSL 同款"创建时刻进分区"通道;Watch 挂入被拒时的替代)。
               Assign 被拒且错误码为 50 时自动切换后备通道:PROC_THREAD_ATTRIBUTE_
               JOB_LIST(MSDN 文档化,Windows 10+)让内核在创建时刻直接把进程放进
               承载 Job,不经 AssignProcessToJobObject(Fix #14;实测 19044 的
               class 43 绑定 Job 拒收 Assign,靠此通道挂载)
      Diagnose 环境探针 + 五臂对照实验:父链 Job 继承探测/出生挂入/普通 Job 对照/
               先收编后绑定反序实验/创建时刻入 Job(JOB_LIST)实验,输出错误码矩阵
               与结论,定位"挂入失败:不支持该请求"(ERROR_NOT_SUPPORTED=50)的
               根因(环境 vs 分区绑定 vs 绑定顺序 vs 创建时刻)
      Status   只读查询:锚定进程健康度 + 系统分区与各分区的页链表统计
      Undo     撤销:停止锚定进程、显式归还物理页;已随句柄清零销毁的分区由内核自动归还
      SelfTest 纯逻辑单元测试,不触碰任何系统 API,任意平台可运行

    对象生命周期(重要):分区与承载 Job 都是命名内核对象,随"最后一个句柄关闭"而销毁,
    不会因为在 \KernelObjects 下有名字而常驻(实测:Apply 进程退出后分区立即消失,
    0xC0000034,划走的物理页被内核自动归还系统)。因此 Apply 结束时拉起隐藏的锚定进程
    (-Mode Keep)持有全部句柄;锚定进程被终止或机器重启时,内核自动销毁分区并把物理页
    归还系统分区 —— 等价于一个"紧急释放开关"。

    重要的接口现实(详见 README):
      * 现代 Windows(1703+)可能无法把"已经运行"的进程挂入分区承载 Job —— 与 Hyper-V/WSL
        的"创建时进 Job"模式一致,出生(创建时刻)挂入是可靠通道;事后挂入是否被内核接受
        依 build 而定,请用 -Mode Diagnose 实测,失败时改用 -Mode Launch(或重启目标
        程序后由 Watch 捕获)。错误 50(ERROR_NOT_SUPPORTED)= 内核拒绝与承载 Job 形成
        有效 Job 层级(嵌套限制),常见于目标进程已属于其他 Job(启动器/容器/NSudo 等)。
      * 文案中的 ProcessMemoryPartition=76 仅在 1507/1511/1607 三个 build 有效;
        1703 起该编号被 ProcessEnergyValues 占用,乱用等于向内核写未知信息类,脚本坚决不用。

.NOTES
    运行要求:Windows 10 1507+ x64;Apply/Watch/Undo 需要管理员 PowerShell。
    状态文件:%ProgramData%\MemoryHotPartition\state.json(分区对象名/页数/Job,供 Undo/Keep 使用)。
    锚定握手:%ProgramData%\MemoryHotPartition\keep.json(锚定进程 PID、HandleOwnerPid
               与各分区句柄值;句柄属于锚定进程表,借用方按 HandleOwnerPid 取源);
    句柄交接:%ProgramData%\MemoryHotPartition\keep-handoff.json(Apply→锚定的句柄值交接单,
               带 ChildPid 归属:锚定只认开给自己的单);
    锚定日志:%ProgramData%\MemoryHotPartition\keep.log。
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Apply', 'Watch', 'Status', 'Undo', 'Keep', 'SelfTest', 'Diagnose', 'Launch')]
    [string]$Mode,

    [Parameter(Mandatory = $false)]
    [string]$Config,

    [Parameter(Mandatory = $false)]
    [switch]$Force,

    [Parameter(Mandatory = $false)]
    [ValidateRange(1, 3600)]
    [int]$WatchIntervalSeconds = 5,

    [Parameter(Mandatory = $false)]
    [switch]$KillJobs,

    # Launch:出生挂入的目标程序完整路径/参数/目标分区名(缺省用配置中第一个分区)
    [Parameter(Mandatory = $false)]
    [string]$LaunchTargetPath,

    [Parameter(Mandatory = $false)]
    [string]$LaunchArguments,

    [Parameter(Mandatory = $false)]
    [string]$LaunchPartitionName,

    # Diagnose:可选的只读探测目标进程 PID,以及实验所用分区名(缺省用第一个分区)
    [Parameter(Mandatory = $false)]
    [int]$DiagnoseTargetPid = 0,

    [Parameter(Mandatory = $false)]
    [string]$DiagnosePartitionName
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# 脚本级状态变量 —— StrictMode 下必须先初始化再读取,否则首次读取即抛
# "检索不到变量"异常(Windows PowerShell 5.1 实测会在 Apply 入口崩溃)。
$script:MhpNativeLoaded = $false

# ===========================================================================
# 内嵌 C# 原生层
# 签名依据(全部经多信源交叉验证,详见 README 附录 A):
#   - NtManagePartition:微软 WDK wdm.h 官方文档(Server 2022 起收录,签名与 ntdll 一致);
#   - NtCreatePartition:5 参(第 5 参 PreferredNode)—— NtRays(反汇编 ntdll stub 生成)、
#     CobaltWhispers、diversenok/NtUtilsLibrary 三方一致;老版 PHNT 的 4 参写法缺末参;
#   - NtOpenPartition:3 参;
#   - 旧导出名 NtCreateMemoryPartition / NtManageHotAddMemory 作为老系统回退。
# C# 语法保持 5.1 自带编译器兼容(无 C#6+ 特性)。
# ===========================================================================
$MhpNativeSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace Mhp.Native
{
    // ---------------- NTSTATUS ----------------
    public static class NtStatus
    {
        public const int SUCCESS = 0;
        public const int INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
        public const int INVALID_PARAMETER = unchecked((int)0xC000000D);
        public const int PRIVILEGE_NOT_HELD = unchecked((int)0xC0000061);
        public const int INSUFFICIENT_RESOURCES = unchecked((int)0xC000009A);
        public const int OBJECT_NAME_NOT_FOUND = unchecked((int)0xC0000034);
        public const int OBJECT_NAME_COLLISION = unchecked((int)0xC0000035);

        public static string Describe(int status)
        {
            try
            {
                int dos = RtlNtStatusToDosError(status);
                if (dos != 0 && dos != 1597) // 1597 = 映射失败占位
                {
                    return string.Format("0x{0:X8} ({1})", status, new Win32Exception(dos).Message);
                }
            }
            catch (Exception) { }
            return string.Format("0x{0:X8}", status);
        }

        [DllImport("ntdll.dll")]
        private static extern int RtlNtStatusToDosError(int Status);
    }

    // ---------------- 分区访问权限(PHNT ntmmapi.h) ----------------
    public static class PartitionAccess
    {
        public const int QUERY_ACCESS = 0x0001;
        public const int MODIFY_ACCESS = 0x0002;
        public const int STANDARD_RIGHTS_REQUIRED = 0x000F0000;
        public const int SYNCHRONIZE = 0x00100000;
        public const int ALL_ACCESS = STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | QUERY_ACCESS | MODIFY_ACCESS;

        // 伪句柄:当前分区 / 系统分区
        public static readonly IntPtr CURRENT_HANDLE = new IntPtr(-1);
        public static readonly IntPtr SYSTEM_HANDLE = new IntPtr(-2);
    }

    // ---------------- PARTITION_INFORMATION_CLASS(现代布局,PHNT ntmmapi.h) ----------------
    public static class PartitionInfoClass
    {
        public const int SystemMemoryPartitionInformation = 0;   // q : MEMORY_PARTITION_CONFIGURATION_INFORMATION
        public const int SystemMemoryPartitionMoveMemory = 1;    // s : MEMORY_PARTITION_TRANSFER_INFORMATION(需 SourceHandle)
        public const int SystemMemoryPartitionAddPagefile = 2;    // s : MEMORY_PARTITION_PAGEFILE_INFORMATION
        public const int SystemMemoryPartitionCombineMemory = 3; // qs: MEMORY_PARTITION_PAGE_COMBINE_INFORMATION
        public const int SystemMemoryPartitionInitialAddMemory = 4;
        public const int SystemMemoryPartitionGetMemoryEvents = 5; // Win10 1703+
    }

    // ---------------- OBJECT_ATTRIBUTES / UNICODE_STRING(x64) ----------------
    [StructLayout(LayoutKind.Sequential)]
    public struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public int Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;

        public static OBJECT_ATTRIBUTES Initialize(IntPtr root, IntPtr pObjectName, int attributes)
        {
            OBJECT_ATTRIBUTES oa = new OBJECT_ATTRIBUTES();
            oa.Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
            oa.RootDirectory = root;
            oa.ObjectName = pObjectName;
            oa.Attributes = attributes;
            return oa;
        }
    }

    // ---------------- MEMORY_PARTITION_TRANSFER_INFORMATION(16 字节,布局稳定) ----------------
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_PARTITION_TRANSFER_INFORMATION
    {
        public UIntPtr NumberOfPages;  // 物理基准页数
        public uint NumaNode;          // 0xFFFFFFFF = 任意/理想节点
        public uint Flags;             // 0
    }

    // ---------------- MEMORY_PARTITION_CONFIGURATION_INFORMATION(x64,现代布局) ----------------
    // 布局随版本演变:PartitionId 自 1709,StandbyPageCountByPriority 自 1703。
    // 查询按候选长度 [240,232,104] 探测;240 为现代 x64 大小(末字段 PartitionId 后对齐)。
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_PARTITION_CONFIGURATION_INFORMATION
    {
        public uint Flags;             // 输入:0 或 1
        public uint NumaNode;          // 输入:0xFFFFFFFF = 聚合全部节点
        public uint Channel;           // 输入:0xFFFFFFFF
        public uint NumberOfNumaNodes; // 输出
        public UIntPtr ResidentAvailablePages;
        public UIntPtr CommittedPages;
        public UIntPtr CommitLimit;
        public UIntPtr PeakCommitment;
        public UIntPtr TotalNumberOfPages;
        public UIntPtr AvailablePages;  // = Zero + Free + Standby
        public UIntPtr ZeroPages;
        public UIntPtr FreePages;
        public UIntPtr StandbyPages;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public UIntPtr[] StandbyPageCountByPriority;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public UIntPtr[] RepurposedPagesByPriority;
        public UIntPtr MaximumCommitLimit;
        public UIntPtr Reserved;
        public uint PartitionId;       // 自 Win10 1709
        public uint PadToEnd;          // 4 字节填充,使结构在所有候选长度下均可安全封送
    }

    // ---------------- JOBOBJECT_MEMORY_PARTITION_INFORMATION(PHNT:ULONG_PTR PartitionId) ----------------
    [StructLayout(LayoutKind.Sequential)]
    public struct JOBOBJECT_MEMORY_PARTITION_INFORMATION
    {
        public UIntPtr PartitionId;
    }

    // ---------------- SYSTEM_BASIC_INFORMATION(取页大小) ----------------
    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_BASIC_INFORMATION
    {
        public uint Reserved1;
        public uint TimerResolution;
        public uint PageSize;
        public uint NumberOfPhysicalPages;
        public uint LowestPhysicalPageNumber;
        public uint HighestPhysicalPageNumber;
        public uint AllocationGranularity;
        public uint MinimumUserModeAddress;
        public uint MaximumUserModeAddress;
        public uint ActiveProcessorsAffinityMask;
        public uint NumberOfProcessors;
    }

    // ---------------- Win32 API ----------------
    public static class Win32
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        // 打开既有命名 Job(Watch/锚定进程复用同一承载 Job)
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern IntPtr OpenJobObject(int desiredAccess, bool inheritHandle, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, ref JOBOBJECT_MEMORY_PARTITION_INFORMATION lpInfo, int cbInfo);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(int access, bool inherit, int pid);

        // 句柄接力:把 hSourceHandle 从 hSourceProcess 复制进 hTargetProcess 的句柄表。
        // DUPLICATE_SAME_ACCESS 下目标句柄保留全部访问权限,是分区句柄存活的唯一可靠通道
        // (分区命名对象是否可按名重开依系统而异,句柄复制不依赖任何名字)。
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool DuplicateHandle(IntPtr hSourceProcess, IntPtr hSourceHandle, IntPtr hTargetProcess, out IntPtr lpTargetHandle, int dwDesiredAccess, bool bInheritHandle, int dwOptions);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder exeName, ref int size);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr processHandle, int access, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LookupPrivilegeValue(string systemName, string privilegeName, out long luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, bool disableAll, ref TOKEN_PRIVILEGES newState, int bufferLength, IntPtr previousState, IntPtr returnLength);

        // ---- Fix #11:挂入诊断与出生挂入通道 ----
        // 只读探测:进程当前是否已被任何 Job 收编(报错 50 时区分"目标已在 Job"与"承载 Job 不可嵌套")
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsProcessInJob(IntPtr ProcessHandle, IntPtr JobHandle, out bool Result);

        // 出生挂入:CREATE_SUSPENDED 创建→挂入承载 Job→ResumeThread(Hyper-V/WSL 同款"创建时刻进 Job")
        // Fix #12:三个字符串槽位一律 IntPtr,由调用方显式分配——PowerShell 给 .NET 方法的
        // string 参数传 $null 时会被静默换成空串 ""(实测:这正是 .NET NullString 类存在的
        // 理由),于是 lpApplicationName="" → 内核把空串当可执行路径 → 路径转换失败 →
        // ERROR_INVALID_NAME(123),换任何目标都一样中招。lpCommandLine 也不走托管 string:
        // MSDN 明言 CreateProcessW 可原地改写该缓冲区,不能传钉住的只读托管字符串(堆损坏
        // 风险),调用方用 StringToHGlobalUni 给可写副本,返回后释放。
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CreateProcessW(IntPtr lpApplicationName, IntPtr lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, int dwCreationFlags, IntPtr lpEnvironment, IntPtr lpCurrentDirectory, ref STARTUPINFOW lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr hProcess, int uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern int WaitForSingleObject(IntPtr hHandle, int dwMilliseconds);

        public const int CREATE_SUSPENDED = 0x00000004;
        public const int CREATE_NEW_CONSOLE = 0x00000010;
        public const int INFINITE = -1;
        public const int WAIT_OBJECT_0 = 0;

        // ---------------- Fix #14:创建时刻入 Job(PROC_THREAD_ATTRIBUTE_JOB_LIST) ----------------
        // MSDN UpdateProcThreadAttribute:JOB_LIST 的 lpValue="a pointer to a list of job handles
        // to be assigned to the child process"(cbSize=数组字节数),Supported in Windows 10+。
        // 内核在创建时刻直接把子进程放进 Job,完全绕过 AssignProcessToJobObject(实测 19044:
        // class 43 绑定的 Job 拒收 Assign/占用的 Job 拒绝再绑,双通道均错误 50)。
        // 属性表机制全部封装在下面的复合函数里(Fix #12 教训:PS 侧编排 P/Invoke 易踩
        // $null→"" 绑定器改写雷,故 STARTUPINFOEXW 缓冲/属性表/句柄数组都在 C# 内分配释放)。
        public const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
        public const uint PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D; // 13 | INPUT(0x00020000)

        [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode)]
        public static extern bool CreateProcessExt(IntPtr lpApplicationName, IntPtr lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, int dwCreationFlags, IntPtr lpEnvironment, IntPtr lpCurrentDirectory, IntPtr lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwCount, uint dwFlags, ref UIntPtr lpSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, UIntPtr Attribute, IntPtr lpValue, UIntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

        [DllImport("kernel32.dll")]
        public static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

        public static bool CreateProcessInJobW(IntPtr lpApplicationName, IntPtr lpCommandLine, IntPtr hJob, int dwCreationFlags, out PROCESS_INFORMATION pi, out uint win32Error)
        {
            pi = new PROCESS_INFORMATION();
            win32Error = 0;
            // MSDN 范式:先传 NULL 查大小(返回 FALSE + ERROR_INSUFFICIENT_BUFFER 属预期)
            UIntPtr size = UIntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            if (size == UIntPtr.Zero) { win32Error = (uint)Marshal.GetLastWin32Error(); return false; }
            IntPtr list = Marshal.AllocHGlobal((int)size.ToUInt64());
            IntPtr jobArray = IntPtr.Zero;
            IntPtr siex = IntPtr.Zero;
            bool initialized = false;
            try
            {
                if (!InitializeProcThreadAttributeList(list, 1, 0, ref size))
                { win32Error = (uint)Marshal.GetLastWin32Error(); return false; }
                initialized = true;
                jobArray = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(jobArray, hJob);
                if (!UpdateProcThreadAttribute(list, 0, new UIntPtr(PROC_THREAD_ATTRIBUTE_JOB_LIST), jobArray, new UIntPtr((uint)IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                { win32Error = (uint)Marshal.GetLastWin32Error(); return false; }
                STARTUPINFOEXW ex = new STARTUPINFOEXW();
                ex.StartupInfo.cb = (uint)Marshal.SizeOf(typeof(STARTUPINFOEXW)); // 112
                ex.lpAttributeList = list;
                siex = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(STARTUPINFOEXW)));
                Marshal.StructureToPtr(ex, siex, false);
                if (!CreateProcessExt(lpApplicationName, lpCommandLine, IntPtr.Zero, IntPtr.Zero, false,
                    dwCreationFlags | (int)EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, IntPtr.Zero, siex, out pi))
                { win32Error = (uint)Marshal.GetLastWin32Error(); return false; }
                return true;
            }
            finally
            {
                // MSDN:lpValue 必须存活到 DeleteProcThreadAttributeList 之后 → 先 Delete 再 Free
                if (initialized) DeleteProcThreadAttributeList(list);
                if (siex != IntPtr.Zero) Marshal.FreeHGlobal(siex);
                if (jobArray != IntPtr.Zero) Marshal.FreeHGlobal(jobArray);
                Marshal.FreeHGlobal(list);
            }
        }
        // WaitForSingleObject 返回值除 WAIT_OBJECT_0 外即失败(如 0xFFFFFFFF),不枚举细类
        public const int WAIT_FAILED = -1;

        public const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        public const int PROCESS_SET_QUOTA = 0x0100;
        // AssignProcessToJobObject 要求句柄同时持有 SET_QUOTA 与 TERMINATE(见 MSDN)
        public const int PROCESS_TERMINATE = 0x0001;
        public const int TOKEN_ADJUST_PRIVILEGES = 0x0020;
        public const int TOKEN_QUERY = 0x0008;
        public const int SE_PRIVILEGE_ENABLED = 0x00000002;
        public const int JOB_OBJECT_ALL_ACCESS = 0x1F001F;
        public const int JOB_OBJECT_QUERY_ACCESS = 0x0004;
        public const int PROCESS_DUP_HANDLE = 0x0040;
        public const int DUPLICATE_SAME_ACCESS = 0x00000002;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privileges;
    }

    // ---- Fix #11:CreateProcessW 出生挂入所需 ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFOW
    {
        public uint cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    // ---- Fix #14:创建时刻入 Job(PROC_THREAD_ATTRIBUTE_JOB_LIST)所需 ----
    // EXTENDED_STARTUPINFO_PRESENT 时 lpStartupInfo 实际指向 STARTUPINFOEXW;
    // x64 上 = 104(STARTUPINFOW)+ 8(属性表指针)= 112,原生层测试断言。
    [StructLayout(LayoutKind.Sequential)]
    public struct STARTUPINFOEXW
    {
        public STARTUPINFOW StartupInfo;
        public IntPtr lpAttributeList;
    }

    // ---------------- ntdll 分区调用 ----------------
    public static class PartitionNative
    {
        // 现代名(5 参):ParentPartitionHandle=NULL → 以系统默认分区为父;PreferredNode=0
        [DllImport("ntdll.dll", EntryPoint = "NtCreatePartition", SetLastError = false)]
        public static extern int NtCreatePartition(IntPtr ParentPartitionHandle, out IntPtr PartitionHandle, int DesiredAccess, ref OBJECT_ATTRIBUTES ObjectAttributes, uint PreferredNode);

        // 老名回退(1511 时代导出):参数顺序不同(handle, access, oa, parent)
        [DllImport("ntdll.dll", EntryPoint = "NtCreateMemoryPartition", SetLastError = false)]
        public static extern int NtCreateMemoryPartition(out IntPtr PartitionHandle, int DesiredAccess, ref OBJECT_ATTRIBUTES ObjectAttributes, IntPtr ParentPartitionHandle);

        [DllImport("ntdll.dll", EntryPoint = "NtOpenPartition", SetLastError = false)]
        public static extern int NtOpenPartition(out IntPtr PartitionHandle, int DesiredAccess, ref OBJECT_ATTRIBUTES ObjectAttributes);

        // 现代名(5 参):MoveMemory 时 Target=目标分区,Source=源分区
        [DllImport("ntdll.dll", EntryPoint = "NtManagePartition", SetLastError = false)]
        public static extern int NtManagePartition(IntPtr TargetHandle, IntPtr SourceHandle, int PartitionInformationClass, IntPtr PartitionInformation, int PartitionInformationLength);

        // 老名回退(3 参)
        [DllImport("ntdll.dll", EntryPoint = "NtManageHotAddMemory", SetLastError = false)]
        public static extern int NtManageHotAddMemory(IntPtr PartitionHandle, IntPtr MemoryInformation, int MemoryInformationLength);

        [DllImport("ntdll.dll")]
        public static extern int NtQuerySystemInformation(int cls, ref SYSTEM_BASIC_INFORMATION info, int len, out int returnLen);

        public const int SystemBasicInformation = 0;
        public const uint MAXULONG = 0xFFFFFFFF;

        // 探测式查询分区统计:先现代 5 参名,再老 3 参名;API 长度按 [240,232,104] 尝试。
        // 缓冲区恒定分配 240 字节(完整结构大小)并整块清零,避免内核只写部分长度时
        // PtrToStructure 越界读;输入头 Flags=mode, NumaNode=MAXULONG, Channel=MAXULONG。
        public static int QueryConfiguration(IntPtr partitionHandle, out MEMORY_PARTITION_CONFIGURATION_INFORMATION result)
        {
            int[] lengths = new int[] { 240, 232, 104 };
            int bufLen = Marshal.SizeOf(typeof(MEMORY_PARTITION_CONFIGURATION_INFORMATION));
            for (int mode = 0; mode <= 1; mode++)
            {
                foreach (int len in lengths)
                {
                    IntPtr buf = Marshal.AllocHGlobal(bufLen);
                    try
                    {
                        // 清零 + 写输入头(NumaNode/Channel = MAXULONG 聚合全部)
                        for (int i = 0; i < bufLen; i += 4) { Marshal.WriteInt32(buf, i, 0); }
                        Marshal.WriteInt32(buf, 0, mode);
                        Marshal.WriteInt32(buf, 4, unchecked((int)MAXULONG));
                        Marshal.WriteInt32(buf, 8, unchecked((int)MAXULONG));

                        int st = SafeManage(partitionHandle, IntPtr.Zero, 0, buf, len);
                        if (st == NtStatus.SUCCESS)
                        {
                            result = (MEMORY_PARTITION_CONFIGURATION_INFORMATION)Marshal.PtrToStructure(buf, typeof(MEMORY_PARTITION_CONFIGURATION_INFORMATION));
                            return st;
                        }
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
            }
            result = new MEMORY_PARTITION_CONFIGURATION_INFORMATION();
            return NtStatus.INFO_LENGTH_MISMATCH;
        }

        // NtManagePartition → 老名 NtManageHotAddMemory 自动回退(EntryPointNotFound 时)
        private static int SafeManage(IntPtr target, IntPtr source, int cls, IntPtr buf, int len)
        {
            try
            {
                return NtManagePartition(target, source, cls, buf, len);
            }
            catch (EntryPointNotFoundException)
            {
                return NtManageHotAddMemory(target, buf, len);
            }
        }

        // 分区间移页(类 1 MoveMemory:Target=目标,Source=源)。返回 NTSTATUS。
        public static int MovePages(IntPtr target, IntPtr source, ulong numberOfPages)
        {
            MEMORY_PARTITION_TRANSFER_INFORMATION ti = new MEMORY_PARTITION_TRANSFER_INFORMATION();
            ti.NumberOfPages = new UIntPtr(numberOfPages);
            ti.NumaNode = MAXULONG;
            ti.Flags = 0;
            IntPtr buf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(MEMORY_PARTITION_TRANSFER_INFORMATION)));
            try
            {
                Marshal.StructureToPtr(ti, buf, false);
                return SafeManage(target, source, 1, buf, Marshal.SizeOf(typeof(MEMORY_PARTITION_TRANSFER_INFORMATION)));
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    // ---------------- 命名分区的 OBJECT_ATTRIBUTES 辅助 ----------------
    public sealed class PartitionNameHelper : IDisposable
    {
        private IntPtr _pUs;
        private IntPtr _pStr;
        private OBJECT_ATTRIBUTES _oa;

        public PartitionNameHelper(string ntPath)
        {
            _pStr = Marshal.StringToHGlobalUni(ntPath);
            UNICODE_STRING us = new UNICODE_STRING();
            us.Length = (ushort)(ntPath.Length * 2);
            us.MaximumLength = us.Length;
            us.Buffer = _pStr;
            _pUs = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            Marshal.StructureToPtr(us, _pUs, false);
            _oa = OBJECT_ATTRIBUTES.Initialize(IntPtr.Zero, _pUs, 0x40 /* OBJ_CASE_INSENSITIVE */);
        }

        public OBJECT_ATTRIBUTES Attributes { get { return _oa; } }

        public void Dispose()
        {
            if (_pUs != IntPtr.Zero) { Marshal.FreeHGlobal(_pUs); _pUs = IntPtr.Zero; }
            if (_pStr != IntPtr.Zero) { Marshal.FreeHGlobal(_pStr); _pStr = IntPtr.Zero; }
            GC.SuppressFinalize(this);
        }
    }

    // ---------------- 进程映像名 ----------------
    public static class ProcessHelper
    {
        public static string GetImageName(IntPtr hProcess)
        {
            StringBuilder sb = new StringBuilder(2048);
            int size = sb.Capacity;
            if (Win32.QueryFullProcessImageName(hProcess, 0, sb, ref size)) { return sb.ToString(); }
            return null;
        }
    }

    // ---------------- 特权 ----------------
    public static class Privilege
    {
        public static string[] EnableAll(string[] privilegeNames)
        {
            System.Collections.Generic.List<string> enabled = new System.Collections.Generic.List<string>();
            IntPtr hToken = IntPtr.Zero;
            try
            {
                if (!Win32.OpenProcessToken(Win32.GetCurrentProcess(), Win32.TOKEN_ADJUST_PRIVILEGES | Win32.TOKEN_QUERY, out hToken))
                    return enabled.ToArray();
                foreach (string name in privilegeNames)
                {
                    long luid;
                    if (!Win32.LookupPrivilegeValue(null, name, out luid)) { continue; }
                    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                    tp.PrivilegeCount = 1;
                    tp.Privileges.Luid.LowPart = (uint)(luid & 0xFFFFFFFFL);
                    tp.Privileges.Luid.HighPart = (int)(luid >> 32);
                    tp.Privileges.Attributes = Win32.SE_PRIVILEGE_ENABLED;
                    // 注意:返回 true 不代表特权真的持有;调用方应在关键操作失败时再检查
                    if (Win32.AdjustTokenPrivileges(hToken, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                        enabled.Add(name);
                }
            }
            catch (Exception) { }
            finally
            {
                if (hToken != IntPtr.Zero) { Win32.CloseHandle(hToken); }
            }
            return enabled.ToArray();
        }
    }
}
'@

function Import-MhpNative {
    # 幂等加载:同一 PowerShell 会话里重复运行本脚本时,Add-Type 会因类型重名报错,
    # 因此用 "类型是否已存在" 探测代替易失的脚本级布尔标志。
    if ('Mhp.Native.PartitionNative' -as [type]) { return }
    Add-Type -TypeDefinition $script:MhpNativeSource -Language CSharp -ErrorAction Stop
}

# ===========================================================================
# 纯逻辑层(任意平台可测试)
# ===========================================================================

function ConvertTo-MhpU64 {
    <#
    .SYNOPSIS 从 IntPtr/UIntPtr/uint64/int/double 等安全取 uint64。
    .DESCRIPTION
        [uint64] 直转 IntPtr 在 PS 5.1/7 均抛(用户实测:Fix #7 交付后 Apply 在
        "准备句柄交接"处崩,就是 [uint64]$partInChild 直转 IntPtr 句柄值 84)。
        指针类(IntPtr/UIntPtr)必须经 .ToUInt64() 取值:[double] 直转 UIntPtr
        在全版本必抛,[uint64] 直转 UIntPtr 在 PS7 可行但 5.1 不可靠,
        统一走编译期绑定,一条路径全覆盖。
    #>
    param($Value)
    if ($null -eq $Value) { return [uint64]0 }
    # IntPtr 只有 ToInt64()(ToUInt64 是 UIntPtr 的方法);[uint64][int64] 对非负句柄值安全。
    if ($Value -is [IntPtr]) { return [uint64]$Value.ToInt64() }
    if ($Value -is [UIntPtr]) { return [uint64]$Value.ToUInt64() }
    return [uint64]$Value
}

function ConvertTo-MhpPageCount {
    <#.SYNOPSIS MB → 物理页数。#>
    param([double]$Megabytes, [uint32]$PageSize = 4096)
    if ($PageSize -eq 0) { return [uint64]0 }
    if ($Megabytes -le 0) { return [uint64]0 }
    $bytes = [double]$Megabytes * 1MB
    if ($bytes -gt 1.8e19) { return [uint64]0 }
    return [uint64][math]::Floor($bytes / $PageSize)
}

function ConvertTo-MhpSizeString {
    param([uint64]$Pages, [uint32]$PageSize = 4096)
    $mb = [double]$Pages * $PageSize / 1MB
    if ($mb -ge 1024) { return ('{0:N2} GiB ({1} 页)' -f ($mb / 1024), $Pages) }
    return ('{0:N2} MB ({1} 页)' -f $mb, $Pages)
}

function Test-MhpIsWindows {
    if (Test-Path -LiteralPath 'variable:IsWindows') { return [bool]$IsWindows }
    return ($env:OS -eq 'Windows_NT')
}

function Get-MhpOsBuild {
    <#.SYNOPSIS 当前 Windows build 号;非 Windows 返回 0。#>
    if (-not (Test-MhpIsWindows)) { return 0 }
    try { return [int][System.Environment]::OSVersion.Version.Build } catch { return 0 }
}

function Select-MhpAttachChannel {
    <#
    .SYNOPSIS 依据 build 选择"进程挂入分区"的通道;返回 'Legacy76' / 'Job43' / 'None'。
    .DESCRIPTION
        Legacy76 = NtSetInformationProcess(ProcessMemoryPartition=76),仅 1507/1511/1607;
        1703 起编号 76 已被 ProcessEnergyValues 占用,绝不可用。
        Job43 = SetInformationJobObject(JobObjectMemoryPartitionInformation=43),
        Win10 1703(RS2)引入;要求进程在创建时进入专用 Job。
    #>
    param([int]$Build)
    if ($Build -in 10240, 10586, 14393) { return 'Legacy76' }
    if ($Build -ge 15063) { return 'Job43' }
    return 'None'
}

function Test-MhpRuleMatch {
    <#.SYNOPSIS 评估单条进程匹配规则(通配符,PowerShell -like 语义,忽略大小写)。#>
    param([psobject]$Rule, [string]$ProcessName, [string]$Path, [string]$CommandLine)
    if ($null -eq $Rule) { return $false }
    if (-not $Rule.PSObject.Properties['Match'] -or -not $Rule.PSObject.Properties['Pattern']) { return $false }
    $kind = [string]$Rule.Match
    $pattern = [string]$Rule.Pattern
    if ([string]::IsNullOrEmpty($pattern)) { return $false }
    switch ($kind) {
        'ProcessName' { return ($ProcessName -like $pattern) }
        'Path'        { return ($Path -like $pattern) }
        'CommandLine' { return ($CommandLine -like $pattern) }
        default       { return $false }
    }
}

function Test-MhpAnyRuleMatch {
    param([object]$Rules, [string]$ProcessName, [string]$Path, [string]$CommandLine)
    if ($null -eq $Rules) { return $false }
    $list = @($Rules)
    if ($list.Count -eq 0) { return $false }
    foreach ($r in $list) {
        if (Test-MhpRuleMatch -Rule $r -ProcessName $ProcessName -Path $Path -CommandLine $CommandLine) { return $true }
    }
    return $false
}

function Split-MhpBatches {
    <#.SYNOPSIS 总页数 → 批次数组(每批 ≤ MaxBatchPages)。#>
    param([uint64]$TotalPages, [uint64]$MaxBatchPages)
    if ($MaxBatchPages -eq 0) { $MaxBatchPages = 16384 }
    $batches = @()
    if ($TotalPages -eq 0) { return $batches }
    $remaining = $TotalPages
    while ($remaining -gt 0) {
        $take = $remaining
        if ($take -gt $MaxBatchPages) { $take = $MaxBatchPages }
        $batches += [uint64]$take
        $remaining -= $take
    }
    return $batches
}

function Test-MhpSafetyGuard {
    <#.SYNOPSIS 守卫:系统可用页是否高于安全下限(页数比较)。#>
    param([uint64]$SystemAvailablePages, [uint64]$MinSystemAvailablePages)
    if ($MinSystemAvailablePages -eq 0) { return $true }
    return ($SystemAvailablePages -gt $MinSystemAvailablePages)
}

# ===========================================================================
# 配置装载与校验(纯逻辑)
# ===========================================================================

function Read-MhpConfig {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { throw '未提供配置文件路径(-Config)。' }
    if (-not (Test-Path -LiteralPath $Path)) { throw "配置文件不存在:$Path" }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    try { return (ConvertFrom-Json $raw) } catch { throw "配置文件不是合法 JSON:$($_.Exception.Message)" }
}

function Test-MhpConfig {
    <#.SYNOPSIS 校验配置;返回错误字符串数组(空 = 通过)。#>
    param([psobject]$Config)
    $errors = @()
    if ($null -eq $Config) { return @('配置为空。') }

    if (-not $Config.PSObject.Properties['Partitions']) {
        return @('缺少 Partitions 字段:至少需要定义一个分区。')
    }
    $parts = @($Config.Partitions)
    if ($parts.Count -eq 0) { $errors += 'Partitions 为空:至少需要定义一个分区。' }

    $seen = @{}
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $p = $parts[$i]
        $tag = "Partitions[$i]"
        if ($null -eq $p) { $errors += "$tag 为 null。"; continue }
        $name = ''
        if ($p.PSObject.Properties['Name']) { $name = [string]$p.Name }
        if ([string]::IsNullOrWhiteSpace($name)) { $errors += "$tag.Name 缺失或为空。" }
        elseif ($seen.ContainsKey($name)) { $errors += "分区名重复:$name(见 $tag)。" }
        else { $seen[$name] = $true }

        if (-not $p.PSObject.Properties['ReserveMB'] -or $null -eq $p.ReserveMB) {
            $errors += "$tag('$name').ReserveMB 缺失。"
        } else {
            $rv = $p.ReserveMB
            $isNum = ($rv -is [double]) -or ($rv -is [int]) -or ($rv -is [long]) -or ($rv -is [decimal])
            if (-not $isNum) { $errors += "$tag('$name').ReserveMB 必须是数字。" }
            elseif ($rv -le 0) { $errors += "$tag('$name').ReserveMB 必须是正数。" }
            elseif ($rv -lt 16) { $errors += "$tag('$name').ReserveMB 过小(<16MB)。" }
        }

        if ($p.PSObject.Properties['Rules'] -and $null -ne $p.Rules) {
            $rules = @($p.Rules)
            for ($j = 0; $j -lt $rules.Count; $j++) {
                $r = $rules[$j]
                if ($null -eq $r) { $errors += "$tag('$name').Rules[$j] 为 null。"; continue }
                $kind = ''
                if ($r.PSObject.Properties['Match']) { $kind = [string]$r.Match }
                if ($kind -notin @('ProcessName', 'Path', 'CommandLine')) {
                    $errors += "$tag('$name').Rules[$j].Match 必须是 ProcessName/Path/CommandLine。"
                }
                $pat = ''
                if ($r.PSObject.Properties['Pattern']) { $pat = [string]$r.Pattern }
                if ([string]::IsNullOrWhiteSpace($pat)) { $errors += "$tag('$name').Rules[$j].Pattern 为空。" }
            }
        }
    }

    if ($Config.PSObject.Properties['Safety'] -and $null -ne $Config.Safety) {
        $s = $Config.Safety
        if ($s.PSObject.Properties['MinSystemAvailableMB'] -and $null -ne $s.MinSystemAvailableMB) {
            $v = $s.MinSystemAvailableMB
            $isNum = ($v -is [double]) -or ($v -is [int]) -or ($v -is [long]) -or ($v -is [decimal])
            if (-not $isNum -or $v -lt 0) { $errors += 'Safety.MinSystemAvailableMB 必须是非负数。' }
        }
        if ($s.PSObject.Properties['MaxSystemReservePercent'] -and $null -ne $s.MaxSystemReservePercent) {
            $v = $s.MaxSystemReservePercent
            $isNum = ($v -is [double]) -or ($v -is [int]) -or ($v -is [long]) -or ($v -is [decimal])
            if (-not $isNum -or $v -le 0 -or $v -gt 90) { $errors += 'Safety.MaxSystemReservePercent 必须在 (0, 90] 区间。' }
        }
        if ($s.PSObject.Properties['MoveBatchPages'] -and $null -ne $s.MoveBatchPages) {
            $v = $s.MoveBatchPages
            $isNum = ($v -is [double]) -or ($v -is [int]) -or ($v -is [long])
            if (-not $isNum -or $v -lt 1) { $errors += 'Safety.MoveBatchPages 必须是正整数(页)。' }
        }
    }
    return $errors
}

# ===========================================================================
# 状态持久化
# ===========================================================================

function Get-MhpStatePath {
    if (Test-MhpIsWindows) {
        $base = Join-Path $env:ProgramData 'MemoryHotPartition'
    } else {
        # 跨平台测试回退(Linux SelfTest)
        $base = Join-Path (Get-Location) 'mhp-state'
    }
    if (-not (Test-Path -LiteralPath $base)) {
        try { New-Item -Path $base -ItemType Directory -Force | Out-Null } catch { }
    }
    return (Join-Path $base 'state.json')
}

function Get-MhpKeepPath {
    <#.SYNOPSIS 锚定握手文件/日志路径(与 state.json 同目录)。#>
    param([switch]$Log, [switch]$Handoff)
    $dir = Split-Path -Parent (Get-MhpStatePath)
    if ($Log) { return (Join-Path $dir 'keep.log') }
    if ($Handoff) { return (Join-Path $dir 'keep-handoff.json') }
    return (Join-Path $dir 'keep.json')
}

function Save-MhpState {
    param([psobject]$State)
    $path = Get-MhpStatePath
    try {
        $State | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
    } catch {
        Write-Warning "状态写入失败(不影响本次操作):$($_.Exception.Message)"
    }
}

function Load-MhpState {
    $path = Get-MhpStatePath
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        return (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json)
    } catch {
        Write-Warning "状态文件损坏,忽略:$($_.Exception.Message)"
        return $null
    }
}

# ===========================================================================
# 锚定进程(Keep):命名内核对象随最后一个句柄关闭而销毁,必须由一个常驻
# 进程持有全部分区/Job 句柄,分区才能在 Apply 结束后继续存在。
# ===========================================================================

function Write-MhpKeepLog {
    param([string]$Message)
    try {
        "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') [PID $PID] $Message" | Add-Content -LiteralPath (Get-MhpKeepPath -Log) -Encoding UTF8
    } catch { }
}

function Get-MhpKeepInfo {
    <#.SYNOPSIS 读 keep.json;返回 $null(无文件)或 { Pid, StartedAt, Anchored[] }。#>
    $path = Get-MhpKeepPath
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try { return (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json) }
    catch { return $null }
}

function Test-MhpKeepAlive {
    <#.SYNOPSIS 锚定进程是否仍在运行(按 keep.json 的 PID + 进程名双重探活,防 PID 复用误报)。#>
    param([psobject]$KeepInfo)
    if ($null -eq $KeepInfo -or -not $KeepInfo.PSObject.Properties['Pid'] -or $null -eq $KeepInfo.Pid) { return $false }
    try {
        $proc = Get-Process -Id ([int]$KeepInfo.Pid) -ErrorAction SilentlyContinue
        if ($null -eq $proc -or $proc.HasExited) { return $false }
        # 锚定进程必是 powershell/pwsh;同名才认(PID 复用防御)
        if ($proc.Name -notin @('powershell', 'pwsh')) { return $false }
        return $true
    } catch { return $false }
}

function Stop-MhpKeep {
    <#.SYNOPSIS 终止既有锚定进程并清握手文件;返回是否确实终止了一个活进程。#>
    $info = Get-MhpKeepInfo
    $stopped = $false
    if (Test-MhpKeepAlive -KeepInfo $info) {
        try {
            Stop-Process -Id ([int]$info.Pid) -Force -ErrorAction Stop
            Write-Host "已停止旧锚定进程(PID $($info.Pid))。"
            $stopped = $true
        } catch {
            Write-Warning "停止旧锚定进程失败(PID $($info.Pid)):$($_.Exception.Message)"
        }
    }
    $path = Get-MhpKeepPath
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    $handoff = Get-MhpKeepPath -Handoff
    if (Test-Path -LiteralPath $handoff) { Remove-Item -LiteralPath $handoff -Force -ErrorAction SilentlyContinue }
    return $stopped
}

# ---------------------------------------------------------------------------
# 句柄交接协议(纯逻辑,Linux 可测)
#   keep-handoff.json = Apply 写、锚定读的一次性"交接单":
#     { Partitions: [{ Name, PartitionHandle, JobHandle }], ForPid, ChildPid, WrittenAt }
#   ForPid=Apply 自己的 PID(仅记档);ChildPid=锚定子进程 PID(归属校验:子进程
#   只认开给自己的单,上一轮残留的旧单会被忽略)。
#   Apply 在子进程拉起后逐分区 DuplicateHandle 把句柄复制进子进程——交接单里的
#   值就是"子进程自己句柄表里的句柄"。子进程直接持有、直接验证、把这些值原样
#   写进 keep.json;Status/Undo/Watch 再从锚定进程(HandleOwnerPid)借用。
#   (Fix #9:旧版让子进程拿这些值从 Apply 反向 DuplicateHandle,是把"子进程的
#   句柄值"当"Apply 的句柄值"用,借到 Apply 表同槽位的无关对象,验证即 0xC0000004。)
#   每一步都落盘,故障排查时能精确定位卡在哪个阶段。
# ---------------------------------------------------------------------------

function Write-MhpKeepHandoff {
    <#
    .SYNOPSIS 写句柄交接单(结构校验 + 数值转换;Linux 可测)。
    .DESCRIPTION
        PartitionHandle 必须非 0(分区是锚定的核心,为 0 等于静默丢分区);
        JobHandle 允许 0(合法表示"该分区无承载 Job",如 Keep/Watch 无 Job 通道)。
        ChildPid 必须为正:锚定子进程靠它校验"这单是开给我的",读到上一轮残留
        旧单(PID 不匹配)会当作没收到继续等,防误锚定已销毁的旧分区句柄值。
    #>
    param([psobject[]]$Entries, [int]$ForPid, [int]$ChildPid = 0)
    $errors = @()
    if ($null -eq $Entries -or @($Entries).Count -eq 0) { throw '交接单为空:没有任何分区条目。' }
    if ($ChildPid -le 0) { throw "交接单缺 ChildPid(=$ChildPid):句柄值只对开给的子进程有效,归属不明即无法交接。" }
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { $errors += '条目为 null'; continue }
        if (-not $e.PSObject.Properties['Name'] -or [string]::IsNullOrWhiteSpace([string]$e.Name)) { $errors += '条目缺 Name' }
        $ph = ConvertTo-MhpU64 $(if ($e.PSObject.Properties['PartitionHandle']) { $e.PartitionHandle } else { $null })
        if ($ph -eq 0) { $errors += "条目 '$($e.Name)' PartitionHandle 无效(0)" }
        # JobHandle 允许 0:合法表示"该分区无承载 Job"(Keep 无 Job 通道),不校验
    }
    if ($errors.Count -gt 0) { throw ("交接单校验失败:{0}" -f ($errors -join '; ')) }
    $obj = [pscustomobject]@{
        ForPid    = $ForPid
        ChildPid  = $ChildPid
        WrittenAt = (Get-Date).ToString('s')
        Partitions = @(@($Entries) | ForEach-Object {
            [pscustomobject]@{
                Name            = [string]$_.Name
                PartitionHandle = ConvertTo-MhpU64 $(if ($_.PSObject.Properties['PartitionHandle']) { $_.PartitionHandle } else { $null })
                JobHandle       = ConvertTo-MhpU64 $(if ($_.PSObject.Properties['JobHandle']) { $_.JobHandle } else { $null })
            }
        })
    }
    $obj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Get-MhpKeepPath -Handoff) -Encoding UTF8
    return $obj
}

function Read-MhpKeepHandoff {
    <#.SYNOPSIS 读交接单;无/损坏 → $null(不抛)。#>
    $path = Get-MhpKeepPath -Handoff
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try { return (Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json) }
    catch { return $null }
}

function Wait-MhpKeepReady {
    <#
    .SYNOPSIS 轮询等待锚定进程就绪(keep.json 出现且 PID 匹配);返回 keep 信息或 $null。
    .DESCRIPTION 纯逻辑,测试用真实子进程验证;进程提前退出 → 返回 @{ Failed = $true; ExitCode }。
    #>
    param([int]$TargetPid, [object]$ProcessObj, [int]$TimeoutSeconds = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        if ($null -ne $ProcessObj) {
            try { $ProcessObj.Refresh(); if ($ProcessObj.HasExited) { return [pscustomobject]@{ Failed = $true; ExitCode = $ProcessObj.ExitCode } } } catch { }
        } elseif ($TargetPid -gt 0) {
            $gp = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
            if ($null -eq $gp) { return [pscustomobject]@{ Failed = $true; ExitCode = $null } }
        }
        $info = Get-MhpKeepInfo
        if ($null -ne $info -and $info.PSObject.Properties['Pid'] -and [int]$info.Pid -eq [int]$TargetPid) { return $info }
    }
    return $null
}

function Get-MhpConfigPartitionName {
    <#.SYNOPSIS 分区名 → 命名内核对象路径(\KernelObjects\ 下)。#>
    param([string]$Name)
    $safe = ($Name -replace '[^A-Za-z0-9_\-]', '_')
    return "\KernelObjects\MhpPartition_$safe"
}

# ===========================================================================
# 运行时层(仅真实 Windows 触达;SelfTest 不进入)
# ===========================================================================

function Get-MhpPageSize {
    if (-not (Test-MhpIsWindows)) { return 4096 }
    Import-MhpNative
    $basic = New-Object Mhp.Native.SYSTEM_BASIC_INFORMATION
    $retLen = 0
    $size = [System.Runtime.InteropServices.Marshal]::SizeOf($basic)
    $st = [Mhp.Native.PartitionNative]::NtQuerySystemInformation([Mhp.Native.PartitionNative]::SystemBasicInformation, [ref]$basic, $size, [ref]$retLen)
    if ($st -ne 0 -or $basic.PageSize -eq 0) { return 4096 }
    return [uint32]$basic.PageSize
}

function Get-MhpNtStatusMessage {
    param([int]$Status)
    Import-MhpNative
    return [Mhp.Native.NtStatus]::Describe($Status)
}

function Enable-MhpPrivileges {
    Import-MhpNative
    return ,([Mhp.Native.Privilege]::EnableAll(@('SeLockMemoryPrivilege', 'SeIncreaseQuotaPrivilege', 'SeDebugPrivilege')))
}

function New-MhpPartition {
    <#
    .SYNOPSIS 创建(或打开既有)命名内存分区;返回 @{Handle; Created}。
    .DESCRIPTION
        先用现代 5 参 NtCreatePartition(PreferredNode=0);导出缺失时回退老名
        NtCreateMemoryPartition(4 参)。STATUS_OBJECT_NAME_COLLISION → 打开既有对象。
    #>
    param([string]$NtName, [int]$DesiredAccess)
    if (-not $DesiredAccess) { $DesiredAccess = [Mhp.Native.PartitionAccess]::ALL_ACCESS }
    Import-MhpNative

    $handle = [IntPtr]::Zero
    $status = -1

    $helper = New-Object Mhp.Native.PartitionNameHelper($NtName)
    try {
        $oa = $helper.Attributes

        # 现代名;EntryPointNotFound → 老名
        $usedModern = $false
        try {
            $status = [Mhp.Native.PartitionNative]::NtCreatePartition([IntPtr]::Zero, [ref]$handle, [Mhp.Native.PartitionAccess]::ALL_ACCESS, [ref]$oa, [uint32]0)
            $usedModern = $true
        } catch [System.Runtime.InteropServices.EntryPointNotFoundException] {
            $status = [Mhp.Native.PartitionNative]::NtCreateMemoryPartition([ref]$handle, [Mhp.Native.PartitionAccess]::ALL_ACCESS, [ref]$oa, [IntPtr]::Zero)
        }
        Write-Verbose ("NtCreatePartition({0}) → {1}" -f $(if ($usedModern) { 'modern5' } else { 'legacy4' }), (Get-MhpNtStatusMessage $status))

        if ($status -eq [Mhp.Native.NtStatus]::OBJECT_NAME_COLLISION) {
            $status = [Mhp.Native.PartitionNative]::NtOpenPartition([ref]$handle, [Mhp.Native.PartitionAccess]::ALL_ACCESS, [ref]$oa)
            if ($status -ne 0) { throw "打开既有分区失败:$NtName - $(Get-MhpNtStatusMessage $status)" }
            return [pscustomobject]@{ Handle = $handle; Created = $false }
        }
        if ($status -ne 0) { throw "创建分区失败:$NtName - $(Get-MhpNtStatusMessage $status)" }
        return [pscustomobject]@{ Handle = $handle; Created = $true }
    }
    finally {
        $helper.Dispose()
    }
}

function Open-MhpPartition {
    param([string]$NtName, [int]$DesiredAccess)
    if (-not $DesiredAccess) { $DesiredAccess = [Mhp.Native.PartitionAccess]::ALL_ACCESS }
    Import-MhpNative
    $helper = New-Object Mhp.Native.PartitionNameHelper($NtName)
    try {
        $oa = $helper.Attributes
        $handle = [IntPtr]::Zero
        $status = [Mhp.Native.PartitionNative]::NtOpenPartition([ref]$handle, $DesiredAccess, [ref]$oa)
        if ($status -ne 0) { throw "打开分区失败:$NtName - $(Get-MhpNtStatusMessage $status)" }
        return $handle
    }
    finally { $helper.Dispose() }
}

function Copy-MhpHandleToPid {
    <#
    .SYNOPSIS 把本进程持有的句柄复制进目标进程(DuplicateHandle);返回目标进程侧新句柄值。
    .DESCRIPTION DUPLICATE_SAME_ACCESS:新句柄保留全部访问权限。用于把分区/Job 句柄
    从 Apply 交给锚定进程——句柄值只在接收方进程内有效,交接单里记录的就是这个数值。
    #>
    param([IntPtr]$Handle, [int]$TargetPid)
    Import-MhpNative
    $hTarget = [Mhp.Native.Win32]::OpenProcess([Mhp.Native.Win32]::PROCESS_DUP_HANDLE, $false, $TargetPid)
    if ($hTarget -eq [IntPtr]::Zero) {
        throw "OpenProcess(PROCESS_DUP_HANDLE) 失败(PID $TargetPid):$([System.ComponentModel.Win32Exception]::new([System.Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)"
    }
    $newHandle = [IntPtr]::Zero
    try {
        $ok = [Mhp.Native.Win32]::DuplicateHandle([Mhp.Native.Win32]::GetCurrentProcess(), $Handle, $hTarget, [ref]$newHandle, 0, $false, [Mhp.Native.Win32]::DUPLICATE_SAME_ACCESS)
        if (-not $ok) {
            throw "DuplicateHandle 失败:$([System.ComponentModel.Win32Exception]::new([System.Runtime.InteropServices.Marshal]::GetLastWin32Error()).Message)"
        }
        return $newHandle
    } finally { Close-MhpHandle $hTarget }
}

function Get-MhpHandleFromPid {
    <#
    .SYNOPSIS 从另一进程把句柄复制回本进程(DuplicateHandle 反向);失败返回 [IntPtr]::Zero。
    .DESCRIPTION 锚定进程用交接单里的句柄值,把 Apply 进程持有的句柄收进来;
    Status/Undo/Watch 用它从锚定进程"借"句柄(锚定不死,分区就还在)。
    #>
    param([uint64]$RemoteHandleValue, [int]$SourcePid)
    Import-MhpNative
    $hSource = [Mhp.Native.Win32]::OpenProcess([Mhp.Native.Win32]::PROCESS_DUP_HANDLE, $false, $SourcePid)
    if ($hSource -eq [IntPtr]::Zero) { return [IntPtr]::Zero }
    $local = [IntPtr]::Zero
    try {
        $ok = [Mhp.Native.Win32]::DuplicateHandle($hSource, [IntPtr]::new([int64]$RemoteHandleValue), [Mhp.Native.Win32]::GetCurrentProcess(), [ref]$local, 0, $false, [Mhp.Native.Win32]::DUPLICATE_SAME_ACCESS)
        if (-not $ok) { return [IntPtr]::Zero }
        return $local
    } finally { Close-MhpHandle $hSource }
}

function Get-MhpAnchorHandles {
    <#
    .SYNOPSIS 从活锚定进程借出某分区的一对句柄 {Partition; Job};失败返回 $null。
    .DESCRIPTION 句柄属于锚定进程的表(keep.json 的 HandleOwnerPid;旧记录无该字段时退回 Pid)。
    #>
    param([string]$Name)
    $keep = Get-MhpKeepInfo
    if (-not (Test-MhpKeepAlive -KeepInfo $keep)) { return $null }
    $ownerPid = $(if ($keep.PSObject.Properties['HandleOwnerPid'] -and $keep.HandleOwnerPid) { [int]$keep.HandleOwnerPid } else { [int]$keep.Pid })
    foreach ($a in @($keep.Anchored)) {
        if ($a -and $a.Name -eq $Name -and $a.PSObject.Properties['PartitionHandle'] -and (ConvertTo-MhpU64 $a.PartitionHandle) -ne 0) {
            $part = Get-MhpHandleFromPid -RemoteHandleValue (ConvertTo-MhpU64 $a.PartitionHandle) -SourcePid $ownerPid
            if ($part -eq [IntPtr]::Zero) { return $null }
            $job = [IntPtr]::Zero
            if ($a.PSObject.Properties['JobHandle'] -and (ConvertTo-MhpU64 $a.JobHandle) -ne 0) {
                $job = Get-MhpHandleFromPid -RemoteHandleValue (ConvertTo-MhpU64 $a.JobHandle) -SourcePid $ownerPid
            }
            return [pscustomobject]@{ Partition = $part; Job = $job }
        }
    }
    return $null
}

function Open-MhpPartitionWithFallback {
    <#
    .SYNOPSIS 命名打开分区;失败时从锚定进程借句柄(DuplicateHandle)。
    .DESCRIPTION
        主通道:按名字打开(若内核把分区名注册进命名空间,这条路最干净)。
        回退通道:从活锚定进程复制句柄——不依赖任何名字,锚定进程存活即分区存活。
        两个通道都失败才抛错。返回 @{ Partition; Job; ViaAnchor }。
    #>
    param([string]$NtName, [string]$Name, [int]$DesiredAccess)
    Import-MhpNative

    # 主通道:命名打开(失败不抛,走回退)
    $h = [IntPtr]::Zero
    try {
        $h = Open-MhpPartition -NtName $NtName -DesiredAccess $DesiredAccess
    } catch { $h = [IntPtr]::Zero }
    if ($h -ne [IntPtr]::Zero) {
        return [pscustomobject]@{ Partition = $h; Job = [IntPtr]::Zero; ViaAnchor = $false }
    }

    # 回退:从锚定进程借
    $anchor = Get-MhpAnchorHandles -Name $Name
    if ($null -ne $anchor) {
        return [pscustomobject]@{ Partition = $anchor.Partition; Job = $anchor.Job; ViaAnchor = $true }
    }
    throw "分区不可达:命名打开失败且无法从锚定进程借句柄(锚定未运行或分区已销毁):$NtName"
}

function Get-MhpPartitionStats {
    <#.SYNOPSIS 查询分区页链表统计(类 0),返回 KB 单位 psobject。#>
    param([IntPtr]$PartitionHandle)
    Import-MhpNative
    $cfg = New-Object Mhp.Native.MEMORY_PARTITION_CONFIGURATION_INFORMATION
    $status = [Mhp.Native.PartitionNative]::QueryConfiguration($PartitionHandle, [ref]$cfg)
    if ($status -ne 0) { throw "查询分区统计失败:$(Get-MhpNtStatusMessage $status)" }

    $pageSize = Get-MhpPageSize
    $kbPerPage = [double]$pageSize / 1KB

    # UIntPtr 字段必须经 .ToUInt64() 取值:[double] 直转 UIntPtr 在 PS 5.1/7 均抛
    # "无法将 System.UIntPtr 值转换为 System.Double"(Windows 实测崩溃点,Fix #5);
    # [uint64] 直转在 PS7 可行但 5.1 不可靠,统一走 .ToUInt64() 编译期绑定。
    $hasPrio = ($null -ne $cfg.StandbyPageCountByPriority) -and ($cfg.StandbyPageCountByPriority.Length -eq 8)
    $hasId = ($cfg.PartitionId -ne 0)

    $stats = [ordered]@{
        PartitionId         = $(if ($hasId) { [int]$cfg.PartitionId } else { $null })
        TotalKB             = [uint64]([double](ConvertTo-MhpU64 $cfg.TotalNumberOfPages) * $kbPerPage)
        AvailableKB         = [uint64]([double](ConvertTo-MhpU64 $cfg.AvailablePages) * $kbPerPage)
        ZeroedKB            = [uint64]([double](ConvertTo-MhpU64 $cfg.ZeroPages) * $kbPerPage)
        FreeKB              = [uint64]([double](ConvertTo-MhpU64 $cfg.FreePages) * $kbPerPage)
        StandbyKB           = [uint64]([double](ConvertTo-MhpU64 $cfg.StandbyPages) * $kbPerPage)
        CommittedKB         = [uint64]([double](ConvertTo-MhpU64 $cfg.CommittedPages) * $kbPerPage)
        CommitLimitKB       = [uint64]([double](ConvertTo-MhpU64 $cfg.CommitLimit) * $kbPerPage)
        PeakCommitKB        = [uint64]([double](ConvertTo-MhpU64 $cfg.PeakCommitment) * $kbPerPage)
        ResidentAvailableKB = [uint64]([double](ConvertTo-MhpU64 $cfg.ResidentAvailablePages) * $kbPerPage)
    }
    if ($hasPrio) {
        $prio = @()
        for ($i = 0; $i -lt 8; $i++) {
            $prio += [pscustomobject]@{ Priority = $i; KB = [uint64]([double](ConvertTo-MhpU64 $cfg.StandbyPageCountByPriority[$i]) * $kbPerPage) }
        }
        $stats['StandbyByPriority'] = $prio
    }
    return [pscustomobject]$stats
}

function Move-MhpPagesToPartition {
    <#
    .SYNOPSIS 从系统分区向目标分区分批移入物理页("硬占用"),每批前做系统可用内存守卫。
    .DESCRIPTION 返回实际成功移入的页数;守卫触发或调用失败时抛异常(已移入页保留)。
    #>
    param(
        [IntPtr]$TargetHandle,
        [uint64]$Pages,
        [psobject]$Safety,
        [string]$PartitionLabel
    )
    Import-MhpNative

    $maxBatch = [uint64]16384
    $minAvailPages = [uint64]0
    if ($null -ne $Safety) {
        if ($Safety.PSObject.Properties['MoveBatchPages'] -and $Safety.MoveBatchPages -gt 0) { $maxBatch = [uint64]$Safety.MoveBatchPages }
        if ($Safety.PSObject.Properties['MinSystemAvailableMB'] -and $null -ne $Safety.MinSystemAvailableMB) {
            $minAvailPages = ConvertTo-MhpPageCount -Megabytes ([double]$Safety.MinSystemAvailableMB) -PageSize (Get-MhpPageSize)
        }
    }

    $sysHandle = [Mhp.Native.PartitionAccess]::SYSTEM_HANDLE
    $batches = Split-MhpBatches -TotalPages $Pages -MaxBatchPages $maxBatch
    $movedTotal = [uint64]0
    $batchIndex = 0
    foreach ($batch in $batches) {
        if ($minAvailPages -gt 0) {
            $sysStats = Get-MhpPartitionStats -PartitionHandle $sysHandle
            $availPages = [uint64][math]::Floor([double]$sysStats.AvailableKB * 1KB / (Get-MhpPageSize))
            if (-not (Test-MhpSafetyGuard -SystemAvailablePages $availPages -MinSystemAvailablePages $minAvailPages)) {
                throw ("安全守卫触发:系统可用内存 {0:N0} 页,低于下限 {1:N0} 页;已移入 {2:N0} 页,中止后续批次。" -f $availPages, $minAvailPages, $movedTotal)
            }
        }
        $status = [Mhp.Native.PartitionNative]::MovePages($TargetHandle, $sysHandle, $batch)
        if ($status -ne 0) {
            throw ("移页失败(第 {0} 批,已成功 {1} 页):{2}" -f ($batchIndex + 1), $movedTotal, (Get-MhpNtStatusMessage $status))
        }
        $movedTotal += $batch
        $batchIndex++
        Write-Verbose ("[{0}] 移入进度:{1}/{2} 页" -f $PartitionLabel, $movedTotal, $Pages)
    }
    return $movedTotal
}

function Move-MhpPagesFromPartition {
    <#.SYNOPSIS Undo:把子分区物理页归还系统分区(一次性按当前总量)。#>
    param([IntPtr]$ChildHandle)
    Import-MhpNative
    $stats = Get-MhpPartitionStats -PartitionHandle $ChildHandle
    $pageSize = Get-MhpPageSize
    $total = [uint64][math]::Floor([double]$stats.TotalKB * 1KB / $pageSize)
    if ($total -eq 0) { return [uint64]0 }
    $status = [Mhp.Native.PartitionNative]::MovePages([Mhp.Native.PartitionAccess]::SYSTEM_HANDLE, $ChildHandle, $total)
    if ($status -ne 0) { throw "归还物理页失败:$(Get-MhpNtStatusMessage $status)" }
    return $total
}

function Set-MhpJobPartition {
    <#
    .SYNOPSIS Job → 分区绑定(SetInformationJobObject 类 43;Win10 1703+)。
    .DESCRIPTION 缓冲区格式双尝试:先 {PartitionId}(PHNT 结构),失败再按句柄值(diversenok 注解)。
    #>
    param([IntPtr]$JobHandle, [IntPtr]$PartitionHandle, [int]$PartitionId)
    Import-MhpNative
    $size = [System.Runtime.InteropServices.Marshal]::SizeOf([type][Mhp.Native.JOBOBJECT_MEMORY_PARTITION_INFORMATION])

    $info = New-Object Mhp.Native.JOBOBJECT_MEMORY_PARTITION_INFORMATION
    $info.PartitionId = [UIntPtr]::new([uint64]$PartitionId)
    $ok = [Mhp.Native.Win32]::SetInformationJobObject($JobHandle, 43, [ref]$info, $size)
    if ($ok) {
        # Fix #14:报告生效格式——实测 19044 上 PartitionId 格式报"句柄无效"(6),真身是句柄格式;
        # 此行让证据链落进用户输出,不再静默双试。
        Write-Host '  分区绑定格式:PartitionId(PHNT 结构)生效。' -ForegroundColor DarkGray
        return
    }

    $err1 = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    $info2 = New-Object Mhp.Native.JOBOBJECT_MEMORY_PARTITION_INFORMATION
    $info2.PartitionId = [UIntPtr]::new([uint64]$PartitionHandle.ToInt64())
    $ok = [Mhp.Native.Win32]::SetInformationJobObject($JobHandle, 43, [ref]$info2, $size)
    if ($ok) {
        Write-Host '  分区绑定格式:分区句柄值(diversenok 注解)生效。' -ForegroundColor DarkGray
        return
    }

    $err2 = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    $m1 = [System.ComponentModel.Win32Exception]::new($err1).Message
    $m2 = [System.ComponentModel.Win32Exception]::new($err2).Message
    throw "SetInformationJobObject(43) 两种缓冲格式均失败:PartitionId→$m1;Handle→$m2"
}

function New-MhpJobForPartition {
    <#
    .SYNOPSIS 为分区创建(或复用既有)命名承载 Job 并绑定;返回 Job 句柄。
    .DESCRIPTION
        重复 Apply 时旧锚定进程仍持有同名 Job,CreateJobObject 会以 ERROR_ALREADY_EXISTS
        语义返回同对象的句柄——但 Job 上旧绑定的分区可能已销毁,所以无论新旧,
        一律重新 SetInformationJobObject(43) 绑到本次的分区句柄/Id。
    #>
    param([IntPtr]$PartitionHandle, [int]$PartitionId, [string]$JobName)
    Import-MhpNative
    $job = [Mhp.Native.Win32]::CreateJobObject([IntPtr]::Zero, $JobName)
    if ($job -eq [IntPtr]::Zero) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "CreateJobObject 失败:$([System.ComponentModel.Win32Exception]::new($err).Message)"
    }
    Set-MhpJobPartition -JobHandle $job -PartitionHandle $PartitionHandle -PartitionId $PartitionId
    return $job
}

function Add-MhpProcessHandleToJob {
    <#
    .SYNOPSIS 把已持有的进程句柄挂入 Job(结构化结果,不吞错误码)。
    .DESCRIPTION
        Attach-MhpProcessToJob 与 Launch/Diagnose 的共用原语:两个失败阶段如实上报
        (Stage='OpenProcess':打不开目标进程;Stage='Assign':内核拒绝挂入,错误码
        50=ERROR_NOT_SUPPORTED 即"无法与承载 Job 形成有效 Job 层级",Fix #11)。
    #>
    param([IntPtr]$JobHandle, [IntPtr]$ProcessHandle)
    Import-MhpNative
    if ([Mhp.Native.Win32]::AssignProcessToJobObject($JobHandle, $ProcessHandle)) {
        return [pscustomobject]@{ Ok = $true; Stage = $null; Error = $null }
    }
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    return [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = $err }
}

function Open-MhpCarrierJobHandle {
    <#
    .SYNOPSIS 打开分区的命名承载 Job(OpenJobObject;优先直接借锚定的,失败再按名打开)。
    #>
    param([psobject]$Opened, [string]$PartitionName)
    Import-MhpNative
    if ($Opened.Job -ne [IntPtr]::Zero) { return $Opened.Job }
    $jobName = "MhpJob_{0}" -f ($PartitionName -replace '[^A-Za-z0-9_\-]', '_')
    $job = [Mhp.Native.Win32]::OpenJobObject([Mhp.Native.Win32]::JOB_OBJECT_ALL_ACCESS, $false, $jobName)
    if ($job -eq [IntPtr]::Zero) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "打开承载 Job 失败:$jobName - $([System.ComponentModel.Win32Exception]::new($err).Message)(请先运行 -Mode Apply)"
    }
    return $job
}

function Test-MhpProcessInAnyJob {
    <#
    .SYNOPSIS 只读探测:进程当前是否已被任何 Job 收编;打开失败返回 $null(与"不在 Job"区分)。
    .DESCRIPTION
        报错 50 时的关键分流证据:目标已在别的 Job(启动器/容器/NSudo 等收编)→ 应改用
        Launch 出生挂入或换启动方式;目标不在任何 Job → 承载 Job(绑定内存分区,class 43)
        在该内核上不可被事后嵌套 → 事后挂入通道对该 build 不可用,出生挂入是唯一通道。
    #>
    param([int]$ProcessId)
    Import-MhpNative
    $hProc = [Mhp.Native.Win32]::OpenProcess([Mhp.Native.Win32]::PROCESS_QUERY_LIMITED_INFORMATION, $false, $ProcessId)
    if ($hProc -eq [IntPtr]::Zero) { return $null }
    try {
        $inJob = $false
        if (-not [Mhp.Native.Win32]::IsProcessInJob($hProc, [IntPtr]::Zero, [ref]$inJob)) {
            return $null
        }
        return [bool]$inJob
    } finally {
        [void][Mhp.Native.Win32]::CloseHandle($hProc)
    }
}

function Start-MhpChildProcess {
    <#
    .SYNOPSIS CREATE_SUSPENDED 创建子进程并返回 {ProcessHandle; ThreadHandle; Pid}(失败抛异常)。
    .DESCRIPTION
        出生挂入通道的入口(Hyper-V/WSL 同款"创建时刻进 Job"):挂入成功后 ResumeThread;
       失败则 TerminateProcess 清场——挂起状态下进程尚无任何用户代码执行,终止零副作用。
        CREATE_NEW_CONSOLE 让目标程序自带控制台(它不依赖父控制台,Watch/Launch 退出互不影响)。
    #>
    param([string]$TargetPath, [string]$Arguments)
    Import-MhpNative
    if (-not (Test-Path -LiteralPath $TargetPath)) {
        throw "目标程序不存在:$TargetPath"
    }
    $si = New-Object Mhp.Native.STARTUPINFOW
    $si.cb = [System.Runtime.InteropServices.Marshal]::SizeOf([type][Mhp.Native.STARTUPINFOW])
    $pi = New-Object Mhp.Native.PROCESS_INFORMATION
    $cmd = ('"{0}"' -f $TargetPath)
    if ($Arguments) { $cmd = "$cmd $Arguments" }
    $flags = [Mhp.Native.Win32]::CREATE_SUSPENDED -bor [Mhp.Native.Win32]::CREATE_NEW_CONSOLE
    # Fix #12:lpApplicationName/lpCurrentDirectory 必须传真 NULL——$null 传给 string 参数会被
    # PowerShell 换成 ""(lpApplicationName="" → 错误 123"文件名、目录名或卷标语法不正确"),
    # 故 C# 声明里这两个槽位是 IntPtr,这里传 [IntPtr]::Zero;lpCommandLine 按 MSDN
    # "CreateProcessW 可原地改写"用 HGlobal 可写副本,调用返回后即可释放(子进程已取走自己的副本)。
    $cmdPtr = [System.Runtime.InteropServices.Marshal]::StringToHGlobalUni($cmd)
    try {
        $ok = [Mhp.Native.Win32]::CreateProcessW([IntPtr]::Zero, $cmdPtr, [IntPtr]::Zero, [IntPtr]::Zero, $false, $flags, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$si, [ref]$pi)
        if (-not $ok) {
            $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            throw "CreateProcessW(CREATE_SUSPENDED) 失败:$([System.ComponentModel.Win32Exception]::new($err).Message)"
        }
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::FreeHGlobal($cmdPtr)
    }
    return [pscustomobject]@{ ProcessHandle = $pi.hProcess; ThreadHandle = $pi.hThread; Pid = [int]$pi.dwProcessId }
}

function Start-MhpChildProcessInJob {
    <#
    .SYNOPSIS 创建时刻直接在指定 Job 内创建挂起子进程(PROC_THREAD_ATTRIBUTE_JOB_LIST),返回 {ProcessHandle; ThreadHandle; Pid}。
    .DESCRIPTION
        Fix #14 通道:MSDN 文档化属性(UpdateProcThreadAttribute,Windows 10+)——
        lpValue=Job 句柄数组,内核在创建时刻直接收编,不经 AssignProcessToJobObject。
        实测(19044):class 43 绑定的 Job 拒收 Assign(错误 50)、已收编进程的 Job
        拒绝再绑(错误 50)——创建时刻入 Job 是该 build 唯一可行的挂载通道。
        属性表/STARTUPINFOEXW 的分配与释放在 C# 复合函数 CreateProcessInJobW 内完成
        (Fix #12 教训:PS 侧编排 P/Invoke 会踩 $null→"" 绑定器改写雷)。
    #>
    param([string]$TargetPath, [string]$Arguments, [IntPtr]$JobHandle)
    Import-MhpNative
    if (-not (Test-Path -LiteralPath $TargetPath)) { throw "目标程序不存在:$TargetPath" }
    if ($JobHandle -eq [IntPtr]::Zero) { throw 'Start-MhpChildProcessInJob 需要有效的 Job 句柄。' }
    $cmd = ('"{0}"' -f $TargetPath)
    if ($Arguments) { $cmd = "$cmd $Arguments" }
    $flags = [Mhp.Native.Win32]::CREATE_SUSPENDED -bor [Mhp.Native.Win32]::CREATE_NEW_CONSOLE
    $cmdPtr = [System.Runtime.InteropServices.Marshal]::StringToHGlobalUni($cmd)
    try {
        $pi = New-Object Mhp.Native.PROCESS_INFORMATION
        $err = [uint32]0
        $ok = [Mhp.Native.Win32]::CreateProcessInJobW([IntPtr]::Zero, $cmdPtr, $JobHandle, $flags, [ref]$pi, [ref]$err)
        if (-not $ok) {
            throw ("CreateProcessInJobW(JOB_LIST 属性)失败(错误码 {0}):{1}" -f $err, [System.ComponentModel.Win32Exception]::new([int]$err).Message)
        }
    } finally {
        [void][System.Runtime.InteropServices.Marshal]::FreeHGlobal($cmdPtr)
    }
    return [pscustomobject]@{ ProcessHandle = $pi.hProcess; ThreadHandle = $pi.hThread; Pid = [int]$pi.dwProcessId }
}

function Test-MhpProcessInSpecificJob {
    <#.SYNOPSIS 只读断言:进程(已有句柄)是否在指定 Job 内;$null=探测失败(与"不在"区分)。#>
    param([IntPtr]$ProcessHandle, [IntPtr]$JobHandle)
    Import-MhpNative
    $inJob = $false
    if (-not [Mhp.Native.Win32]::IsProcessInJob($ProcessHandle, $JobHandle, [ref]$inJob)) { return $null }
    return [bool]$inJob
}

function Attach-MhpProcessToJob {
    <#
    .SYNOPSIS 把进程挂入分区承载 Job;返回 @{ Ok; Stage; Error } 结构化结果。
    .DESCRIPTION
        分两个失败阶段如实上报(Fix #10:旧版两点都塌缩成裸 $false,Watch 只能硬编码
        猜"可能已属于其他 Job",真实错误码全丢):
          Stage='OpenProcess'   打不开目标进程(权限不足/进程已退出/受保护进程)
          Stage='Assign'        AssignProcessToJobObject 失败(常见:进程在极早期已被
                                别的 Job 抢先收编、权限不足、受限进程)
        Ok=$true 时 Error 为 $null。调用方按 Stage 给出针对性提示,不再猜测。
    #>
    param([IntPtr]$JobHandle, [int]$ProcessId)
    Import-MhpNative
    $hProc = [Mhp.Native.Win32]::OpenProcess(([Mhp.Native.Win32]::PROCESS_SET_QUOTA -bor [Mhp.Native.Win32]::PROCESS_TERMINATE -bor [Mhp.Native.Win32]::PROCESS_QUERY_LIMITED_INFORMATION), $false, $ProcessId)
    if ($hProc -eq [IntPtr]::Zero) {
        $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        return [pscustomobject]@{ Ok = $false; Stage = 'OpenProcess'; Error = $err }
    }
    try {
        return Add-MhpProcessHandleToJob -JobHandle $JobHandle -ProcessHandle $hProc
    } finally {
        [void][Mhp.Native.Win32]::CloseHandle($hProc)
    }
}

function Get-MhpAttachFailureMessage {
    <#
    .SYNOPSIS 把 Attach-MhpProcessToJob 的失败结果转成可行动的警告文案(纯逻辑,Linux 可测)。
    .DESCRIPTION
        按失败阶段 + 真实 Win32 错误码分流(Fix #11:50=ERROR_NOT_SUPPORTED 是内核拒绝
        形成 Job 嵌套层级,与权限问题 5=ERROR_ACCESS_DENIED 不同因不同解):
          OpenProcess 阶段      → 权限不足/进程已退出;
          Assign+50 且已在Job    → 目标先被别的 Job(启动器/容器/NSudo)收编,无法与
                                   承载 Job 形成有效层级 → 改用 -Mode Launch;
          Assign+50 且不在Job    → 此 build 的分区承载 Job 不支持事后挂入(仅创建
                                   时刻可挂,与 Hyper-V/WSL 一致)→ Launch + Diagnose 复核;
          Assign+50 探测不可用   → -Mode Diagnose 五臂对照实验定位;
          Assign+5              → 受保护进程/权限不足。
        InJobProbe 由调用方(Watch/Launch/Diagnose)用 Test-MhpProcessInAnyJob 实测后传入:
        $true / $false / $null(打不开,探测失败)。
        -BirthAttach 开关(Launch/Diagnose 臂 1 传):出生挂入语境下的 50 分流——
        "改用 -Mode Launch" 在这里就是循环建议,改为指向 Diagnose 的四臂对照/换控制台。
    #>
    param([psobject]$Attach, [string]$ProcessName, [int]$ProcessId, [object]$InJobProbe = $null, [switch]$BirthAttach)
    $err = [int]$Attach.Error
    $w32msg = [System.ComponentModel.Win32Exception]::new($err).Message
    if ($Attach.Stage -eq 'OpenProcess') {
        if ($err -eq 5) {
            return ("挂入失败:打不开进程 {0} (PID {1}):{2}(拒绝访问:受保护进程或权限不足;Watch 需管理员 + SeDebugPrivilege)" -f $ProcessName, $ProcessId, $w32msg)
        }
        return ("挂入失败:打不开进程 {0} (PID {1}):{2}(错误码 {3};权限不足或进程已退出)" -f $ProcessName, $ProcessId, $w32msg, $err)
    }
    if ($err -eq 50) {
        if ($BirthAttach) {
            if ($InJobProbe -eq $true) {
                return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}。实测:挂起态子进程出生即已在 Job 中(继承了父链——本脚本/控制台被启动器、NSudo、容器等收编),任何挂入都要过嵌套关。对策:换干净控制台(普通管理员 PowerShell,不经启动器)重跑 -Mode Diagnose 复核" -f $ProcessName, $ProcessId, $w32msg)
            }
            if ($InJobProbe -eq $false) {
                return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}。实测:挂起态子进程不在任何 Job,内核仍拒绝出生挂入——该内核的 class 43 绑定 Job 拒收 Assign 通道(见 Diagnose 臂 1/臂 4 判据)。对策:创建时刻收编(PROC_THREAD_ATTRIBUTE_JOB_LIST)是该 build 唯一可用挂载通道,Launch 已自动切换此后备;独立取证跑 -Mode Diagnose 看臂 5" -f $ProcessName, $ProcessId, $w32msg)
            }
            return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}。出生挂入被拒(嵌套限制);请运行 -Mode Diagnose 五臂对照实验定位" -f $ProcessName, $ProcessId, $w32msg)
        }
        if ($InJobProbe -eq $true) {
            return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}。实测:进程已被其他 Job 收编(启动器/容器/NSudo 等先到先得),承载 Job 无法与之形成有效 Job 层级;请改用 -Mode Launch 从本脚本启动目标程序,或换不经 Job 的启动方式" -f $ProcessName, $ProcessId, $w32msg)
        }
        if ($InJobProbe -eq $false) {
            return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}。实测:进程不在任何 Job,内核仍拒绝——此 build 的分区承载 Job 不支持事后挂入(仅创建时刻可挂,与 Hyper-V/WSL 一致);请改用 -Mode Launch(出生挂入),可用 -Mode Diagnose 复核" -f $ProcessName, $ProcessId, $w32msg)
        }
        return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}。内核拒绝形成有效 Job 层级(嵌套限制);Job 归属探测不可用,请运行 -Mode Diagnose 做四臂对照实验定位" -f $ProcessName, $ProcessId, $w32msg)
    }
    if ($err -eq 5) {
        return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}(拒绝访问:目标可能是受保护进程,或权限不足)" -f $ProcessName, $ProcessId, $w32msg)
    }
    return ("挂入失败:AssignProcessToJobObject({0}, PID {1}):{2}(错误码 {3})" -f $ProcessName, $ProcessId, $w32msg, $err)
}

function Get-MhpProcessInfoById {
    <#.SYNOPSIS 取进程完整映像路径;失败返回 $null。#>
    param([int]$ProcessId)
    Import-MhpNative
    $hProc = [Mhp.Native.Win32]::OpenProcess([Mhp.Native.Win32]::PROCESS_QUERY_LIMITED_INFORMATION, $false, $ProcessId)
    if ($hProc -eq [IntPtr]::Zero) { return $null }
    try {
        return [Mhp.Native.ProcessHelper]::GetImageName($hProc)
    } finally {
        [void][Mhp.Native.Win32]::CloseHandle($hProc)
    }
}

function Close-MhpHandle {
    param([IntPtr]$Handle)
    if ($Handle -eq [IntPtr]::Zero) { return }
    try { Import-MhpNative; [void][Mhp.Native.Win32]::CloseHandle($Handle) } catch { }
}

# ===========================================================================
# 锚定进程本体(-Mode Keep;由 Apply 自动拉起,无需手动运行)
# ===========================================================================

function Invoke-MhpKeep {
    <#
    .SYNOPSIS 锚定进程:接收 Apply 的句柄交接,验证后永久持有,写 keep.json 就绪。
    .DESCRIPTION
        协议(零缺口句柄接力):Apply 拉起本进程 → Apply 把分区/Job 句柄 DuplicateHandle
        复制进本进程句柄表 → Apply 写 keep-handoff.json(交接单,记录复制进本进程的
        句柄值 + ChildPid 归属)→ 本进程读交接单,校验 ChildPid 匹配自己后**直接持有**
        这些句柄(它们已在本进程表里;Fix #9:旧版反向 DuplicateHandle 是把本进程的
        句柄值当 Apply 的用,从 Apply 表复制出无关对象,验证 0xC0000004)→ 用句柄
        真实查询一次分区统计(验证有效)→ 写 keep.json(PID+句柄值+HandleOwnerPid)
        就绪 → 删交接单。Apply 轮询到 keep.json 后才关闭自己的句柄并退出。
        退出(被杀/keep.json 被删)即释放全部句柄 → 分区销毁、页归还(紧急释放语义)。
    #>
    param([psobject]$Config)

    # ---- 前台特权自检:与 Apply 同令牌拉起,理应为管理员 ----
    $elevated = $false
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $elevated = (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }
    if (-not $elevated) {
        throw "锚定进程需要管理员权限(父进程 Apply 已是管理员;此异常说明 Keep 被手动以非管理员运行)。"
    }

    [void](Enable-MhpPrivileges)

    # ---- 等待交接单(最多 60 秒;只认开给本进程的单,旧残留单忽略)----
    $handoff = $null
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $h = Read-MhpKeepHandoff
        if ($null -ne $h) {
            if ($h.PSObject.Properties['ChildPid'] -and [int]$h.ChildPid -eq $PID) {
                $handoff = $h
                break
            }
            # ChildPid 不匹配:上一轮残留的旧单(句柄值属于已退出的旧子进程),忽略并继续等。
            Write-MhpKeepLog ("忽略过期交接单(单上 ChildPid={0},本进程 PID={1})" -f $(if ($h.PSObject.Properties['ChildPid']) { $h.ChildPid } else { '缺失' }), $PID)
        }
        Start-Sleep -Milliseconds 250
    }
    if ($null -eq $handoff) { throw "60 秒内未收到句柄交接单(keep-handoff.json);父进程 Apply 可能已失败退出,详见 $(Get-MhpKeepPath -Log)。" }
    Write-MhpKeepLog ("收到交接单:{0} 个分区,ForPid={1},ChildPid={2},WrittenAt={3}" -f @($handoff.Partitions).Count, $handoff.ForPid, $handoff.ChildPid, $handoff.WrittenAt)

    # ---- 直接持有交接句柄(Fix #9:句柄已由 Apply 复制进本进程表,直接用)----
    # 交接单里的值就是"本进程句柄表里的句柄",直接转回 IntPtr 即本进程的有效句柄;
    # 旧版在这里反向 DuplicateHandle,把子进程的句柄值当 Apply 的句柄用,从 Apply 表
    # 复制出无关对象,验证时 0xC0000004(用户实测 keep.log)。
    $handles = @()
    $anchored = @()
    $allOk = $true
    foreach ($entry in @($handoff.Partitions)) {
        $name = [string]$entry.Name
        # 交接单经 JSON 往返,数值可能回来是 Int64;句柄字段统一经 ConvertTo-MhpU64,
        # 防 IntPtr/Int64 直转踩 PS 类型转换地雷(Fix #8 同源修复)。
        $ph = ConvertTo-MhpU64 $(if ($entry.PSObject.Properties['PartitionHandle']) { $entry.PartitionHandle } else { 0 })
        $jh = ConvertTo-MhpU64 $(if ($entry.PSObject.Properties['JobHandle']) { $entry.JobHandle } else { 0 })
        $partLocal = [IntPtr]::new([int64]$ph)
        $jobLocal = [IntPtr]::new([int64]$jh)
        # 验证:本进程表里的句柄必须能真实查到分区统计
        try {
            $stats = Get-MhpPartitionStats -PartitionHandle $partLocal
            $handles += $partLocal
            if ($jh -ne 0) { $handles += $jobLocal }
            $anchored += [pscustomobject]@{
                Name            = $name
                # 句柄值入 keep.json 供 Status/Undo/Watch 从本进程借用(HandleOwnerPid=本进程)。
                PartitionHandle = $ph
                JobHandle       = $jh
                VerifiedKB      = [uint64]$stats.TotalKB
            }
            Write-MhpKeepLog ("分区 {0} 已锚定并验证(句柄 0x{1:X},总 {2} KB,Job 句柄 0x{3:X})" -f $name, $ph, $stats.TotalKB, $jh)
        } catch {
            $allOk = $false
            Write-MhpKeepLog ("失败:验证句柄时分区统计查询失败:{0}:{1}" -f $name, $_.Exception.Message)
        }
    }
    if (-not $allOk -or $handles.Count -eq 0) {
        $handles | ForEach-Object { Close-MhpHandle $_ }
        throw "锚定失败:有分区句柄无法接收或验证(详见 $(Get-MhpKeepPath -Log))。"
    }

    # ---- 就绪:写 keep.json(带句柄值,供 Status/Undo/Watch 从本进程借用),删交接单 ----
    $keepInfo = [pscustomobject]@{
        Pid             = $PID
        HandleOwnerPid  = $PID   # 句柄属于本进程表;借用方用它作 DuplicateHandle 的源 PID(Fix #9:不再默认是 Apply)
        StartedAt       = (Get-Date).ToString('s')
        Anchored        = $anchored
    }
    try { $keepInfo | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Get-MhpKeepPath) -Encoding UTF8 }
    catch {
        $handles | ForEach-Object { Close-MhpHandle $_ }
        throw "无法写握手文件 keep.json:$($_.Exception.Message)"
    }
    Remove-Item -LiteralPath (Get-MhpKeepPath -Handoff) -Force -ErrorAction SilentlyContinue
    Write-MhpKeepLog '锚定就绪(进入持句柄循环)'

    # ---- 持有循环:keep.json 被删除或进程被杀即退出 ----
    try {
        while ($true) {
            if (-not (Test-Path -LiteralPath (Get-MhpKeepPath))) {
                Write-MhpKeepLog '检测到 keep.json 被删除,主动退出并释放句柄。'
                break
            }
            Start-Sleep -Seconds 30
        }
    } finally {
        $handles | ForEach-Object { Close-MhpHandle $_ }
        Write-MhpKeepLog '锚定进程退出,已释放全部分区/Job 句柄。'
    }
}

function Start-MhpKeepProcess {
    <#
    .SYNOPSIS 拉起锚定子进程,把句柄复制给它,等它确认就绪。
    .DESCRIPTION
        顺序是本修复的核心:先拉子进程 → 逐分区 DuplicateHandle 把句柄复制进子进程
        (此时父进程句柄仍然持有,对象存活有保障;复制出的值只对子进程的句柄表有效)
        → 写交接单(带 ChildPid 归属)→ 子进程直接持有交接句柄、验证、写 keep.json →
        父进程看到就绪才返回。从分区创建到锚定就绪,任何瞬间都至少有一个进程持有句柄,
        不依赖命名打开是否可用。
    #>
    param([string]$ScriptPath, [string]$ConfigPath, [psobject[]]$HandleEntries)

    # 幂等:已有活锚定则先终止(重复 Apply 场景,旧分区已随旧锚定销毁,由 Apply 重建)
    [void](Stop-MhpKeep)

    # 清理可能残留的旧交接单,避免子进程读到上一轮的
    $handoffPath = Get-MhpKeepPath -Handoff
    if (Test-Path -LiteralPath $handoffPath) { Remove-Item -LiteralPath $handoffPath -Force -ErrorAction SilentlyContinue }

    $psExe = (Get-Process -Id $PID).Path
    if (-not $psExe) { $psExe = 'powershell.exe' }
    $proc = Start-Process -FilePath $psExe -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
        '-File', $ScriptPath, '-Mode', 'Keep', '-Config', $ConfigPath
    ) -PassThru -WindowStyle Hidden
    Write-Host ("锚定进程已拉起(PID {0}),准备句柄交接..." -f $proc.Id)

    # ---- 逐分区把句柄复制进子进程(DuplicateHandle),记下子进程侧句柄值 ----
    # 句柄值是 IntPtr,[uint64] 直转在 PS 5.1/7 均抛,必须经 ConvertTo-MhpU64(Fix #8)。
    $entries = @()
    foreach ($he in @($HandleEntries)) {
        $partInChild = Copy-MhpHandleToPid -Handle $he.PartitionHandle -TargetPid $proc.Id
        $jobInChild = [uint64]0
        if ($he.JobHandle -and $he.JobHandle -ne [IntPtr]::Zero) {
            $jobDup = Copy-MhpHandleToPid -Handle $he.JobHandle -TargetPid $proc.Id
            $jobInChild = ConvertTo-MhpU64 $jobDup
        }
        $entries += [pscustomobject]@{
            Name            = [string]$he.Name
            PartitionHandle = ConvertTo-MhpU64 $partInChild
            JobHandle       = ConvertTo-MhpU64 $jobInChild
        }
    }

    # ---- 写交接单(ChildPid=子进程:句柄值只对子进程的表有效;ForPid=Apply 仅记档)----
    [void](Write-MhpKeepHandoff -Entries $entries -ForPid $PID -ChildPid $proc.Id)

    # ---- 等就绪 ----
    $info = Wait-MhpKeepReady -TargetPid $proc.Id -ProcessObj $proc -TimeoutSeconds 90
    if ($null -eq $info) {
        try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch { }
        throw "等待锚定进程就绪超时(90 秒);详情见 $(Get-MhpKeepPath -Log)"
    }
    if ($info.PSObject.Properties['Failed'] -and $info.Failed) {
        throw "锚定进程异常退出(ExitCode=$($info.ExitCode));详情见 $(Get-MhpKeepPath -Log)"
    }
    return $info
}

function Invoke-MhpApply {
    param([psobject]$Config, [string]$ConfigFile)

    $build = Get-MhpOsBuild
    $channel = Select-MhpAttachChannel -Build $build
    Write-Host "系统 build=$build;挂载通道=$channel" -ForegroundColor Cyan

    $enabled = Enable-MhpPrivileges
    Write-Host ("已请求特权:{0}" -f ($(if ($enabled -and $enabled.Count) { $enabled -join ', ' } else { '无(如 Create/Move 失败请检查管理员与 SeLockMemoryPrivilege)' })))

    $pageSize = Get-MhpPageSize
    $safety = $null
    if ($Config.PSObject.Properties['Safety']) { $safety = $Config.Safety }

    # 全局守卫参数
    $sysStats = Get-MhpPartitionStats -PartitionHandle ([Mhp.Native.PartitionAccess]::SYSTEM_HANDLE)
    $totalPhysMb = [math]::Round([double]$sysStats.TotalKB / 1KB)
    $availPhysMb = [math]::Round([double]$sysStats.AvailableKB / 1KB)
    Write-Host ("系统物理内存:{0} MB;当前可用:{1} MB" -f $totalPhysMb, $availPhysMb)

    $maxPct = 60
    if ($null -ne $safety -and $safety.PSObject.Properties['MaxSystemReservePercent'] -and $null -ne $safety.MaxSystemReservePercent) {
        $maxPct = [int]$safety.MaxSystemReservePercent
    }

    $state = [pscustomobject]@{
        AppliedAt  = (Get-Date).ToString('s')
        Build      = $build
        PageSize   = $pageSize
        Channel    = $channel
        Partitions = @()
    }

    # 句柄交接列表:循环里创建的分区/Job 句柄收集于此,延迟到锚定就绪后才关闭
    $handleEntries = @()

    foreach ($p in @($Config.Partitions)) {
        $name = [string]$p.Name
        $ntName = Get-MhpConfigPartitionName -Name $name
        Write-Host "`n=== 分区:$name ===" -ForegroundColor Cyan

        $part = New-MhpPartition -NtName $ntName
        Write-Host ($(if ($part.Created) { "已创建分区对象:$ntName" } else { "分区对象已存在,复用:$ntName" }))

        $stats0 = Get-MhpPartitionStats -PartitionHandle $part.Handle
        $partitionId = $stats0.PartitionId
        if ($partitionId) { Write-Host "分区编号(PartitionId):$partitionId" }

        # 计划移页量(含复用分区时的差额补足)
        $pages = ConvertTo-MhpPageCount -Megabytes ([double]$p.ReserveMB) -PageSize $pageSize
        $capPages = ConvertTo-MhpPageCount -Megabytes ([double]([math]::Floor([double]$totalPhysMb * $maxPct / 100))) -PageSize $pageSize
        if ($pages -gt $capPages) {
            throw ("ReserveMB({0} MB)超过安全上限:物理内存({1} MB)的 {2}%。请在配置中调低 ReserveMB 或放宽 Safety.MaxSystemReservePercent。" -f [double]$p.ReserveMB, $totalPhysMb, $maxPct)
        }

        if (-not $part.Created) {
            $havePages = [uint64][math]::Floor([double]$stats0.TotalKB * 1KB / $pageSize)
            if ($havePages -ge $pages) {
                Write-Host ("分区已有 {0},满足 {1},不再移页。" -f (ConvertTo-MhpSizeString -Pages $havePages -PageSize $pageSize), (ConvertTo-MhpSizeString -Pages $pages -PageSize $pageSize))
                $pages = [uint64]0
            } elseif ($havePages -gt 0) {
                $need = $pages - $havePages
                Write-Host ("分区已有 {0},补足差额:还需移入 {1}。" -f (ConvertTo-MhpSizeString -Pages $havePages -PageSize $pageSize), (ConvertTo-MhpSizeString -Pages $need -PageSize $pageSize))
                $pages = $need
            }
        }

        if ($pages -gt 0) {
            Write-Host ("开始硬占用:向分区移入 {0} ..." -f (ConvertTo-MhpSizeString -Pages $pages -PageSize $pageSize))
            $moved = Move-MhpPagesToPartition -TargetHandle $part.Handle -Pages $pages -Safety $safety -PartitionLabel $name
            Write-Host ("硬占用完成:实际移入 {0}。" -f (ConvertTo-MhpSizeString -Pages $moved -PageSize $pageSize)) -ForegroundColor Green
        }

        # 承载 Job(挂载通道)。命名确定性(MhpJob_<name>):无随机后缀,
        # 锚定进程与 Watch 靠名字重开同一 Job,避免每次运行堆出一批孤儿 Job。
        $jobHandle = [IntPtr]::Zero
        $jobName = $null
        if ($channel -eq 'Job43') {
            $jobName = "MhpJob_{0}" -f ($name -replace '[^A-Za-z0-9_\-]', '_')
            $jobHandle = New-MhpJobForPartition -PartitionHandle $part.Handle -PartitionId $partitionId -JobName $jobName
            Write-Host "已创建分区承载 Job:$jobName"
        }

        # 既有进程处理(仅提示;现代系统无热迁移通道)
        if ($channel -eq 'Legacy76') {
            Write-Warning "Legacy76 通道(1507/1511/1607):脚本不直接改写已运行进程的分区归属。"
            Write-Warning "请在目标程序启动前先运行 Apply,再配合 -Mode Watch 捕获新实例。"
        } elseif ($channel -eq 'Job43') {
            $running = @(Get-Process | Where-Object {
                $rules = $null
                if ($p.PSObject.Properties['Rules']) { $rules = $p.Rules }
                Test-MhpAnyRuleMatch -Rules $rules -ProcessName ([string]$_.Name) -Path ([string](Get-MhpProcessInfoById -ProcessId ([int]$_.Id))) -CommandLine ''
            })
            if ($running.Count -gt 0) {
                Write-Warning ("匹配到 {0} 个已在运行的进程,现代 Windows 无法热迁移它们(内核无公开通道):{1}" -f $running.Count, (($running | Select-Object -First 8 -ExpandProperty Name) -join ', '))
                Write-Warning "请退出这些程序后重启(配合 -Mode Watch 自动捕获新实例)。"
            }
        }

        # 状态记录
        $state.Partitions += [pscustomobject]@{
            Name         = $name
            NtName       = $ntName
            JobName      = $jobName
            ReserveMB    = [double]$p.ReserveMB
            PlannedPages = ConvertTo-MhpPageCount -Megabytes ([double]$p.ReserveMB) -PageSize $pageSize
            PartitionId  = $partitionId
        }

        $stats = Get-MhpPartitionStats -PartitionHandle $part.Handle
        Write-Host ("分区统计: 总 {0} MB | 可用 {1} MB | Zeroed {2} MB | Free {3} MB | Standby {4} MB | Committed {5} MB" -f `
            [math]::Round([double]$stats.TotalKB/1KB), [math]::Round([double]$stats.AvailableKB/1KB), `
            [math]::Round([double]$stats.ZeroedKB/1KB), [math]::Round([double]$stats.FreeKB/1KB), `
            [math]::Round([double]$stats.StandbyKB/1KB), [math]::Round([double]$stats.CommittedKB/1KB))

        # 命名打开自检(诊断探针,不改变流程):本进程仍持有句柄时分区的"按名重开"能力。
        # 成功 → 该内核确实把分区名注册进对象命名空间,命名通道可用;
        # 0xC0000034 → 分区名从未注册(本 build 的 NtCreatePartition 不注册名字),
        # 此时跨进程访问只能靠句柄接力(Keep/Status/Undo/Watch 的回退通道)。
        # 结果写入 state(Probe 列),两种情况都属预期,失败不是错误。
        $probe = 'NotRun'
        try {
            $ph = Open-MhpPartition -NtName $ntName -DesiredAccess ([Mhp.Native.PartitionAccess]::QUERY_ACCESS)
            Close-MhpHandle $ph
            $probe = 'NameOpenOk'
        } catch {
            $probe = 'NameOpenFail'
        }
        Write-Host ("命名打开自检:{0}" -f $(if ($probe -eq 'NameOpenOk') { "成功(分区名已注册,跨进程可按名重开)" } else { "失败(本内核不注册分区名;跨进程走句柄接力通道)" }))
        Add-Member -InputObject $state.Partitions[-1] -NotePropertyName Probe -NotePropertyValue $probe -Force

        # 句柄保持打开,收集进交接列表:延迟到锚定 Ready 后才关闭(零缺口接力)
        $handleEntries += [pscustomobject]@{
            Name            = $name
            NtName          = $ntName
            PartitionHandle = $part.Handle
            JobHandle       = $jobHandle
        }
    }

    Save-MhpState -State $state

    # ---- 拉起锚定进程并完成句柄接力 ----
    # 分区与承载 Job 的存活完全依赖"至少一个进程持有句柄"(Fix #6/#7):
    # Apply 退出前必须把句柄经 DuplicateHandle 交给常驻锚定进程,全程无瞬间真空。
    if (($channel -eq 'Job43' -or $channel -eq 'Legacy76') -and $handleEntries.Count -gt 0) {
        $scriptPath = $PSCommandPath
        if ([string]::IsNullOrEmpty($scriptPath)) { $scriptPath = $MyInvocation.MyCommand.ScriptBlock.File }
        $keepInfo = Start-MhpKeepProcess -ScriptPath $scriptPath -ConfigPath $ConfigFile -HandleEntries $handleEntries
        Write-Host ("锚定就绪:分区与承载 Job 的句柄已交接给常驻进程(PID {0});终止该进程即可立即释放全部分区。" -f $keepInfo.Pid) -ForegroundColor Green
    } else {
        # 无锚定通道(理论不应发生):如实说明句柄将随本进程退出而释放
        Write-Warning "未能拉起锚定进程:句柄将随本进程退出而释放,分区会随之销毁(此为异常路径,请反馈)。"
    }

    # 锚定已确认持有句柄,本进程的句柄使命完成,现在才关闭
    foreach ($he in @($handleEntries)) {
        if ($he.JobHandle -and $he.JobHandle -ne [IntPtr]::Zero) { Close-MhpHandle $he.JobHandle }
        Close-MhpHandle $he.PartitionHandle
    }

    Write-Host "`nApply 完成。状态已保存:$(Get-MhpStatePath)" -ForegroundColor Green
    if ($channel -eq 'Job43') {
        Write-Host "下一步:运行 -Mode Watch(自动把新启动的匹配进程挂入分区),或手动重启目标程序后重新 Apply。" -ForegroundColor Yellow
    }
}

function Invoke-MhpStatus {
    param([psobject]$Config)

    # ---- 锚定进程健康度(分区存活的必要条件)----
    $keepInfo = Get-MhpKeepInfo
    $state = Load-MhpState
    if (Test-MhpKeepAlive -KeepInfo $keepInfo) {
        Write-Host ("=== 锚定进程 ===`n存活(PID {0},启动于 {1});分区句柄由其持有(DuplicateHandle 接力),分区因此存活。" -f $keepInfo.Pid, $keepInfo.StartedAt) -ForegroundColor Green
    } else {
        Write-Host "=== 锚定进程 ===`n未运行或无记录:分区与承载 Job 已(或即将)销毁;如需分区请重新 Apply。" -ForegroundColor Yellow
    }
    # 命名打开探针结论(如果 Apply 记录过)
    if ($null -ne $state -and $state.PSObject.Properties['Partitions'] -and @($state.Partitions).Count -gt 0) {
        $first = @($state.Partitions)[0]
        if ($first.PSObject.Properties['Probe']) {
            if ($first.Probe -eq 'NameOpenOk') {
                Write-Host "命名通道:可用(分区名已注册进对象命名空间,可按名重开)。"
            } elseif ($first.Probe -eq 'NameOpenFail') {
                Write-Host "命名通道:不可用(本内核不把分区名注册进命名空间;跨进程访问依赖锚定进程的句柄接力)。"
            }
        }
    }

    Write-Host "`n=== 系统分区(全局页链表) ===" -ForegroundColor Cyan
    $sys = Get-MhpPartitionStats -PartitionHandle ([Mhp.Native.PartitionAccess]::SYSTEM_HANDLE)
    Write-Host ("总 {0} MB | 可用 {1} MB | Zeroed {2} MB | Free {3} MB | Standby {4} MB | Committed {5} MB" -f `
        [math]::Round([double]$sys.TotalKB/1KB), [math]::Round([double]$sys.AvailableKB/1KB), `
        [math]::Round([double]$sys.ZeroedKB/1KB), [math]::Round([double]$sys.FreeKB/1KB), `
        [math]::Round([double]$sys.StandbyKB/1KB), [math]::Round([double]$sys.CommittedKB/1KB))
    if ($sys.PSObject.Properties['StandbyByPriority'] -and $sys.StandbyByPriority) {
        Write-Host ("Standby 按优先级(MB):{0}" -f (($sys.StandbyByPriority | ForEach-Object { '{0}:{1}' -f $_.Priority, [math]::Round([double]$_.KB/1KB) }) -join '  '))
    }

    foreach ($p in @($Config.Partitions)) {
        $name = [string]$p.Name
        $ntName = Get-MhpConfigPartitionName -Name $name
        Write-Host "`n=== 分区:$name ===" -ForegroundColor Cyan
        try {
            $opened = Open-MhpPartitionWithFallback -NtName $ntName -Name $name -DesiredAccess ([Mhp.Native.PartitionAccess]::QUERY_ACCESS)
            try {
                if ($opened.ViaAnchor) { Write-Host "  (句柄借自锚定进程 PID $($keepInfo.Pid))" -ForegroundColor DarkGray }
                $stats = Get-MhpPartitionStats -PartitionHandle $opened.Partition
                Write-Host ("总 {0} MB | 可用 {1} MB | Zeroed {2} MB | Free {3} MB | Standby {4} MB | Committed {5} MB | PartitionId {6}" -f `
                    [math]::Round([double]$stats.TotalKB/1KB), [math]::Round([double]$stats.AvailableKB/1KB), `
                    [math]::Round([double]$stats.ZeroedKB/1KB), [math]::Round([double]$stats.FreeKB/1KB), `
                    [math]::Round([double]$stats.StandbyKB/1KB), [math]::Round([double]$stats.CommittedKB/1KB), `
                    $(if ($stats.PartitionId) { $stats.PartitionId } else { 'N/A(老系统布局)' }))
                if ($stats.PSObject.Properties['StandbyByPriority'] -and $stats.StandbyByPriority) {
                    Write-Host ("Standby 按优先级(MB):{0}" -f (($stats.StandbyByPriority | ForEach-Object { '{0}:{1}' -f $_.Priority, [math]::Round([double]$_.KB/1KB) }) -join '  '))
                }
            } finally { Close-MhpHandle $opened.Partition }
        } catch {
            Write-Warning "分区 $name 不可用:$($_.Exception.Message)"
        }
    }
}

function Invoke-MhpUndo {
    param([psobject]$Config, [bool]$KillJobs)

    $state = Load-MhpState
    if ($null -eq $state -or -not $state.PSObject.Properties['Partitions'] -or @($state.Partitions).Count -eq 0) {
        Write-Warning "状态文件为空,改为按配置文件中的分区名尝试撤销。"
        $names = @($Config.Partitions | ForEach-Object { [string]$_.Name })
    } else {
        $names = @($state.Partitions | ForEach-Object { [string]$_.Name })
    }

    [void](Enable-MhpPrivileges)

    foreach ($name in $names) {
        $ntName = Get-MhpConfigPartitionName -Name $name
        Write-Host "`n=== 撤销分区:$name ===" -ForegroundColor Cyan
        try {
            $opened = Open-MhpPartitionWithFallback -NtName $ntName -Name $name
        } catch {
            Write-Warning "跳过(分区对象不可达:命名打开失败且锚定进程不可用——分区已随锚定终止/重启而销毁,或从未创建):$($_.Exception.Message)"
            continue
        }
        try {
            if ($opened.ViaAnchor) { Write-Host "  (句柄借自锚定进程)" -ForegroundColor DarkGray }
            $stats = Get-MhpPartitionStats -PartitionHandle $opened.Partition
            if ([double]$stats.TotalKB -le 0) {
                Write-Host "分区内已无物理页,无需归还。"
            } else {
                $give = Move-MhpPagesFromPartition -ChildHandle $opened.Partition
                Write-Host ("已归还系统分区:{0}。" -f (ConvertTo-MhpSizeString -Pages $give -PageSize (Get-MhpPageSize))) -ForegroundColor Green
            }
        } finally {
            Close-MhpHandle $opened.Partition
        }
    }

    # ---- 停锚定进程(在归还之后):锚定还持有句柄,空分区对象随它退出而销毁 ----
    $keepInfo = Get-MhpKeepInfo
    if (Test-MhpKeepAlive -KeepInfo $keepInfo) {
        [void](Stop-MhpKeep)
        Write-Host "锚定进程已停止;空分区对象随最后一个句柄关闭而销毁。"
    } else {
        Write-Host "未发现存活锚定进程(分区对象应已销毁)。"
    }

    # 清状态
    Save-MhpState -State ([pscustomobject]@{ AppliedAt = $null; Build = (Get-MhpOsBuild); Partitions = @() })
    Write-Host "`nUndo 完成:已划入的物理页全部归还系统分区。" -ForegroundColor Green
    if ($KillJobs) {
        Write-Warning "-KillJobs:分区承载 Job 中的进程建议人工确认后终止(脚本不自动杀进程)。"
    }
}

function Invoke-MhpWatch {
    param([psobject]$Config, [int]$IntervalSeconds)

    $build = Get-MhpOsBuild
    $channel = Select-MhpAttachChannel -Build $build
    if ($channel -ne 'Job43') {
        throw "Watch 模式需要 Job 挂载通道(Windows 10 1703+,JobObjectMemoryPartitionInformation=43);当前 build=$build,通道=$channel。"
    }

    Write-Host "Watch 启动:每 $IntervalSeconds 秒扫描新进程并挂入匹配分区(Ctrl+C 退出)。" -ForegroundColor Cyan

    # 挂入 = OpenProcess(SET_QUOTA|TERMINATE) + AssignProcessToJobObject:对受保护/
    # 其他会话/更高完整性进程,管理员令牌也需要 SeDebugPrivilege 才能打开(Fix #10:
    # 旧版 Watch 漏了这一步,Apply/Keep/Undo 都有,挂入系统性失败)。
    $enabled = Enable-MhpPrivileges
    Write-Host ("已请求特权:{0}" -f ($(if ($enabled -and $enabled.Count) { $enabled -join ', ' } else { '无(挂入失败时请检查管理员与 SeDebugPrivilege)' })))

    $jobs = @{}
    foreach ($p in @($Config.Partitions)) {
        $name = [string]$p.Name
        $ntName = Get-MhpConfigPartitionName -Name $name
        # 命名打开 + 锚定回退;承载 Job 同样优先按名开,失败借锚定的
        $opened = Open-MhpPartitionWithFallback -NtName $ntName -Name $name
        $h = $opened.Partition
        $stats = Get-MhpPartitionStats -PartitionHandle $h
        $job = Open-MhpCarrierJobHandle -Opened $opened -PartitionName $name
        $jobs[$name] = [pscustomobject]@{ PartitionHandle = $h; JobHandle = $job; Rules = $(if ($p.PSObject.Properties['Rules']) { $p.Rules } else { $null }) }
        Write-Host ("  分区 {0} 就绪(PartitionId={1},句柄来源:{2})" -f $name, $stats.PartitionId, $(if ($opened.ViaAnchor) { '锚定进程' } else { '命名打开' }))
    }

    $seen = @{}
    Get-Process | ForEach-Object { $seen[[int]$_.Id] = $true }

    try {
        while ($true) {
            foreach ($proc in @(Get-Process)) {
                if ($seen.ContainsKey([int]$proc.Id)) { continue }
                $seen[[int]$proc.Id] = $true
                $path = Get-MhpProcessInfoById -ProcessId ([int]$proc.Id)
                foreach ($name in @($jobs.Keys)) {
                    $j = $jobs[$name]
                    if (Test-MhpAnyRuleMatch -Rules $j.Rules -ProcessName ([string]$proc.Name) -Path ([string]$path) -CommandLine '') {
                        $attach = Attach-MhpProcessToJob -JobHandle $j.JobHandle -ProcessId ([int]$proc.Id)
                        if ($attach.Ok) {
                            Write-Host ("[{0}] 新进程挂入分区 {1}:{2} (PID {3})" -f (Get-Date).ToString('HH:mm:ss'), $name, $proc.Name, $proc.Id) -ForegroundColor Green
                        } else {
                            # Assign 阶段失败时内联实测 Job 归属(错误 50 的关键分流证据,Fix #11)
                            $probe = $null
                            if ($attach.Stage -eq 'Assign') { $probe = Test-MhpProcessInAnyJob -ProcessId ([int]$proc.Id) }
                            Write-Warning ("[{0}] {1}" -f (Get-Date).ToString('HH:mm:ss'), (Get-MhpAttachFailureMessage -Attach $attach -ProcessName ([string]$proc.Name) -ProcessId ([int]$proc.Id) -InJobProbe $probe))
                        }
                        break
                    }
                }
            }
            Start-Sleep -Seconds $IntervalSeconds
        }
    }
    finally {
        foreach ($name in @($jobs.Keys)) {
            Close-MhpHandle $jobs[$name].JobHandle
            Close-MhpHandle $jobs[$name].PartitionHandle
        }
        Write-Host "Watch 退出,已释放全部分区与 Job 句柄。"
    }
}

function Resolve-MhpPartitionForNewMode {
    <#
    .SYNOPSIS Launch/Diagnose 共用:解析目标分区名(缺省取配置第一个)并打开分区+承载 Job。
    #>
    param([psobject]$Config, [string]$RequestedName)
    $parts = @($Config.Partitions)
    if ($RequestedName) {
        $match = @($parts | Where-Object { [string]$_.Name -eq $RequestedName })
        if ($match.Count -eq 0) { throw "配置中不存在名为 '$RequestedName' 的分区(可用:$($(if ($parts.Count) { ($parts | ForEach-Object { $_.Name }) -join ', ' } else { '无' })))。" }
        $name = $RequestedName
    } else {
        if ($parts.Count -eq 0) { throw '配置中没有任何分区。' }
        $name = [string]$parts[0].Name
    }
    $ntName = Get-MhpConfigPartitionName -Name $name
    $opened = Open-MhpPartitionWithFallback -NtName $ntName -Name $name
    try {
        $job = Open-MhpCarrierJobHandle -Opened $opened -PartitionName $name
    } catch {
        Close-MhpHandle $opened.Partition
        throw
    }
    return [pscustomobject]@{ Name = $name; Opened = $opened; JobHandle = $job }
}

function Invoke-MhpLaunch {
    <#
    .SYNOPSIS 出生挂入:CREATE_SUSPENDED 创建目标程序→挂入承载 Job→恢复运行(错误 50 自动 JOB_LIST 后备)。
    .DESCRIPTION
        Hyper-V/WSL 同款"创建时刻进 Job"通道,是 Watch 事后挂入被拒(错误 50)时的可靠
        替代:挂入发生在进程首个用户指令执行之前,不存在"先被别的 Job 收编"的竞态,
        也不依赖该 build 是否允许事后挂入。挂入失败则 TerminateProcess 清场(挂起状态
        下零副作用),成功后 ResumeThread,句柄随即关闭——Job 关联持续到进程退出
        (MSDN:job 在最后一个句柄关闭且所有被收编进程退出后才销毁)。
        Fix #14:Assign 被拒且错误码恰为 50 时(实测 19044:class 43 绑定的 Job 拒收
        Assign),自动切换后备通道 PROC_THREAD_ATTRIBUTE_JOB_LIST(MSDN 文档化,
        Windows 10+):内核在创建时刻直接把子进程放进承载 Job,不经
        AssignProcessToJobObject。后备成功以 IsProcessInJob(承载 Job)=True 为断言,
        并附分区 Committed 增量作统计证据;后备失败则两通道错误链一并抛出。
    #>
    param([psobject]$Config, [string]$TargetPath, [string]$Arguments, [string]$PartitionName)

    if (-not $TargetPath) { throw '-Mode Launch 需要 -LaunchTargetPath <目标程序完整路径>(可选 -LaunchArguments 传参、-LaunchPartitionName 选分区,缺省用配置第一个分区)。' }
    $build = Get-MhpOsBuild
    $channel = Select-MhpAttachChannel -Build $build
    if ($channel -ne 'Job43') {
        throw "Launch 模式需要 Job 挂载通道(Windows 10 1703+);当前 build=$build,通道=$channel。"
    }

    $enabled = Enable-MhpPrivileges
    Write-Host ("已请求特权:{0}" -f ($(if ($enabled -and $enabled.Count) { $enabled -join ', ' } else { '无(挂入失败时请检查管理员与 SeDebugPrivilege)' })))

    $res = Resolve-MhpPartitionForNewMode -Config $Config -RequestedName $PartitionName
    $opened = $res.Opened
    try {
        $stats = Get-MhpPartitionStats -PartitionHandle $opened.Partition
        Write-Host ("目标分区 {0}:总 {1} MB | 可用 {2} MB | PartitionId {3};句柄来源:{4}" -f `
            $res.Name, [math]::Round([double]$stats.TotalKB/1KB), [math]::Round([double]$stats.AvailableKB/1KB), `
            $(if ($stats.PartitionId) { $stats.PartitionId } else { 'N/A' }), $(if ($opened.ViaAnchor) { '锚定进程' } else { '命名打开' }))

        Write-Host ("创建(挂起)→挂入承载 Job→恢复:{0} {1}" -f $TargetPath, $Arguments)
        $child = Start-MhpChildProcess -TargetPath $TargetPath -Arguments $Arguments
        $resumed = $false
        $viaJobList = $false
        try {
            # Fix #13:出生即探测 Job 归属——挂起态子进程若已继承父链的 Job(启动器/NSudo/
            # 容器收编),错误 50 的文案能直接指向"换干净控制台"而不是循环建议 Launch。
            $bornInJob = Test-MhpProcessInAnyJob -ProcessId $child.Pid
            $attach = Add-MhpProcessHandleToJob -JobHandle $res.JobHandle -ProcessHandle $child.ProcessHandle
            if (-not $attach.Ok) {
                $msg = Get-MhpAttachFailureMessage -Attach $attach -ProcessName ([System.IO.Path]::GetFileName($TargetPath)) -ProcessId $child.Pid -InJobProbe $bornInJob -BirthAttach
                if ([int]$attach.Error -ne 50) { throw $msg }
                # Fix #14:错误 50 → 自动切换"创建时刻入 Job"后备通道。
                # 实测(19044):class 43 绑定的 Job 拒收 AssignProcessToJobObject;
                # MSDN 文档化的 PROC_THREAD_ATTRIBUTE_JOB_LIST(Windows 10+)让内核在
                # 创建时刻直接把子进程放进 Job,完全绕过 Assign。
                Write-Host ("Assign 出生挂入被拒(错误 50),切换后备通道:创建时刻入 Job(PROC_THREAD_ATTRIBUTE_JOB_LIST,MSDN 文档化,Windows 10+)" ) -ForegroundColor Yellow
                Write-Host ("  原因详情:{0}" -f $msg) -ForegroundColor DarkGray
                [void][Mhp.Native.Win32]::TerminateProcess($child.ProcessHandle, 0)
                [void][Mhp.Native.Win32]::CloseHandle($child.ProcessHandle)
                [void][Mhp.Native.Win32]::CloseHandle($child.ThreadHandle)
                $beforeFb = Get-MhpPartitionStats -PartitionHandle $opened.Partition
                try {
                    $child = Start-MhpChildProcessInJob -TargetPath $TargetPath -Arguments $Arguments -JobHandle $res.JobHandle
                } catch {
                    throw ("后备通道(创建时刻入 Job)也失败:{0}两条通道均不可用(Assign→错误 50;JOB_LIST→见前)。请跑 -Mode Diagnose,臂 5 会实测该通道并给出结论。" -f $_.Exception.Message)
                }
                $inCarrier = Test-MhpProcessInSpecificJob -ProcessHandle $child.ProcessHandle -JobHandle $res.JobHandle
                if ($inCarrier -ne $true) {
                    $inTxt = $(if ($null -eq $inCarrier) { '探测失败' } else { 'False' })
                    throw "JOB_LIST 创建成功但归属断言 IsProcessInJob(承载 Job)=$inTxt——进程未真正进入承载 Job,已终止清场(挂起态零副作用)。请跑 -Mode Diagnose 臂 5 复现取证。"
                }
                $viaJobList = $true
            }
            $prev = [Mhp.Native.Win32]::ResumeThread($child.ThreadHandle)
            if ($prev -eq [uint32]::MaxValue) { throw 'ResumeThread 失败(目标进程仍挂起,将终止清场)' }
            $resumed = $true
            if ($viaJobList) {
                Write-Host ("出生挂入成功(后备通道:创建时刻入 Job/JOB_LIST 属性):进程 {0} 直接创建在分区 {1} 的承载 Job 内运行(PID {2});目标程序的物理页将由该分区独立满足。" -f [System.IO.Path]::GetFileName($TargetPath), $res.Name, $child.Pid) -ForegroundColor Green
                Start-Sleep -Seconds 3
                $afterFb = Get-MhpPartitionStats -PartitionHandle $opened.Partition
                $dFb = [double]$afterFb.CommittedKB - [double]$beforeFb.CommittedKB
                if ($dFb -gt 0) {
                    Write-Host ("分区统计证据:Committed 增 +{0:N0} KB——目标进程正在从分区取页。" -f $dFb) -ForegroundColor Green
                } else {
                    Write-Host '分区统计证据:Committed 增量 0(目标此刻几乎不申请新页,不必然失败;归属断言已通过)。' -ForegroundColor Yellow
                }
            } else {
                Write-Host ("出生挂入成功:进程 {0} 已在分区 {1} 的承载 Job 内开始运行(PID {2});目标程序的物理页将由该分区独立满足。" -f [System.IO.Path]::GetFileName($TargetPath), $res.Name, $child.Pid) -ForegroundColor Green
            }
            Write-Host '提示:job 关联持续到进程退出;本脚本退出不影响。可用 -Mode Status 观察分区统计变化。'
        } finally {
            # Fix #13:失败路径必须终止挂起的目标进程再关句柄——此前只关句柄,挂起的进程
            # (零用户代码执行,但进程对象仍在)被永久泄漏(用户实测:Enable.exe PID 6460 挂起残留)。
            if (-not $resumed -and $child.ProcessHandle -ne [IntPtr]::Zero) {
                [void][Mhp.Native.Win32]::TerminateProcess($child.ProcessHandle, 0)
                Write-Host '(挂起的目标进程已终止清场——挂起态下未执行任何用户代码,无副作用。)' -ForegroundColor DarkGray
            }
            [void][Mhp.Native.Win32]::CloseHandle($child.ProcessHandle)
            [void][Mhp.Native.Win32]::CloseHandle($child.ThreadHandle)
        }
    } finally {
        Close-MhpHandle $res.JobHandle
        Close-MhpHandle $opened.Partition
    }
}

function Invoke-MhpDiagnose {
    <#
    .SYNOPSIS 环境探针 + 五臂对照实验,定位挂入失败(尤其错误 50=ERROR_NOT_SUPPORTED)的根因。
    .DESCRIPTION
        环境探针:本脚本进程与新生挂起子进程是否已被 Job 收编(父链继承证据——
             NSudo/启动器/容器常把整条父链放进 Job,子进程出生即继承,任何挂入都要过嵌套关)。
        臂 1(出生挂入):CREATE_SUSPENDED 创建 cmd 子进程→出生即探测 Job 归属→挂入
             承载 Job(Apply 时已先绑 class 43)→成功即恢复;失败(50)须看臂 3/4 才能定性;
        臂 2(重复挂入):臂 1 的进程已被承载 Job 收编后再 Assign 一次 → 相同 Job 的重复
             挂入按 MSDN 应当成功(层级已含);仅臂 1 成功才有意义;
        臂 3(普通 Job 对照,Fix #13 解除"臂 1 成功才跑"的门控):普通空 Job(不绑分区)
             收编同一子进程。臂 1 成功时测"普通 Job 能否嵌套承载 Job";臂 1 失败时测
             "本控制台环境下普通 Job 能否挂入"——环境对照:失败=父链/嵌套问题(与分区无关,
             连普通 Job 都拒),成功=Job 机制正常,疑点收敛到承载 Job 的分区绑定;
        臂 4(顺序实验,Fix #13 新增):新子进程→先挂进普通空 Job→成功后再
             SetInformationJobObject(43) 绑分区(Apply 的反序:先收编后绑定)→恢复→
             观察分区 Committed 增量。两步全绿 = 该 build 上"先绑后挂"被拒但反序可行,
             通道没死只是顺序反了;绑定被拒 = class 43 的 Job 无论顺序都收不了/绑不了;
        臂 5(创建时刻入 Job,Fix #14 新增):带 PROC_THREAD_ATTRIBUTE_JOB_LIST 属性
             (MSDN 文档化,Windows 10+)直接在承载 Job 内创建挂起子进程→断言
             IsProcessInJob(承载 Job)→恢复→看分区统计。这是绕过 AssignProcessToJobObject
             的最后一条通道(内核创建时刻收编,Hyper-V/WSL 同款思路);Launch 已内置
             此属性作为 Assign 被拒(错误 50)时的自动后备。
        结论矩阵 → Get-MhpDiagnoseConclusion。
        -DiagnoseTargetPid 可选:对指定进程只做只读探测(不动它,不开子进程)。
    #>
    param([psobject]$Config, [int]$TargetPid, [string]$PartitionName)

    $build = Get-MhpOsBuild
    $channel = Select-MhpAttachChannel -Build $build
    Write-Host ("build={0};挂载通道={1}" -f $build, $channel)

    # ---- 只读探测臂(可选):-DiagnoseTargetPid <PID> ----
    if ($TargetPid -gt 0) {
        $inJob = Test-MhpProcessInAnyJob -ProcessId $TargetPid
        if ($null -eq $inJob) {
            Write-Warning ("探测进程 PID {0} 失败(打不开:权限不足或已退出);需要管理员 + SeDebugPrivilege。" -f $TargetPid)
            return
        }
        if ($inJob) {
            Write-Host ("实测:PID {0} 已被某个 Job 收编(这正是 Assign 报错误 50 的典型前提;承载 Job 无法与之形成有效层级)。建议:改用 -Mode Launch 从本脚本创建目标程序,或换不经 Job 的启动方式。" -f $TargetPid) -ForegroundColor Yellow
        } else {
            Write-Host ("实测:PID {0} 不在任何 Job;此前挂入失败应归因于承载 Job/内核策略,请跑完整五臂实验:-Mode Diagnose" -f $TargetPid) -ForegroundColor Yellow
        }
        return
    }

    if ($channel -ne 'Job43') {
        throw "Diagnose 五臂实验需要 Job 挂载通道(Windows 10 1703+);当前 build=$build,通道=$channel。"
    }

    $enabled = Enable-MhpPrivileges
    Write-Host ("已请求特权:{0}" -f ($(if ($enabled -and $enabled.Count) { $enabled -join ', ' } else { '无(实验失败时请检查管理员与 SeDebugPrivilege)' })))

    Write-Host "`n=== Diagnose 环境探针 + 五臂对照实验(实验体:cmd 子进程;只动自己创建的进程)===" -ForegroundColor Cyan
    $res = Resolve-MhpPartitionForNewMode -Config $Config -RequestedName $PartitionName
    $opened = $res.Opened
    $child = $null
    $child2 = $null
    $child3 = $null
    $plainJob = [IntPtr]::Zero
    $bindJob = [IntPtr]::Zero
    try {
        $stats = Get-MhpPartitionStats -PartitionHandle $opened.Partition
        Write-Host ("实验用分区 {0}(PartitionId={1})" -f $res.Name, $(if ($stats.PartitionId) { $stats.PartitionId } else { 'N/A' }))

        # ---- 环境探针(Fix #13):本脚本进程是否已被 Job 收编 ----
        # 父链被收编(启动器/NSudo/容器)时,挂起态子进程出生即继承那个 Job,
        # 任何 Assign 都要过嵌套关——这是错误 50 的环境性来源,与分区无关。
        $selfInJob = Test-MhpProcessInAnyJob -ProcessId $PID
        $selfTxt = $(if ($null -eq $selfInJob) { '探测失败(权限不足)' } elseif ($selfInJob) { '是——父链已被 Job 收编(启动器/NSudo/容器等的典型行为)' } else { '否' })
        Write-Host ("`n[环境探针] 本脚本进程(PID {0})是否已在某个 Job 中:{1}" -f $PID, $selfTxt) -ForegroundColor Cyan

        # ---- 臂 1:出生挂入 ----
        Write-Host "`n[臂 1] 出生挂入:CREATE_SUSPENDED 创建 cmd → 挂入承载 Job(Apply 时已先绑 class 43)→ 恢复" -ForegroundColor Cyan
        $cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $child = Start-MhpChildProcess -TargetPath $cmdExe -Arguments '/k echo MhpDiagnoseArm1'
        $bornInJob = Test-MhpProcessInAnyJob -ProcessId $child.Pid
        $bornTxt = $(if ($null -eq $bornInJob) { '探测失败' } elseif ($bornInJob) { '是(出生即继承了父链的 Job——任何挂入都要过嵌套关)' } else { '否' })
        Write-Host ("  出生即探测:挂起态子进程(PID {0})是否已在 Job 中:{1}" -f $child.Pid, $bornTxt)
        $arm1 = Add-MhpProcessHandleToJob -JobHandle $res.JobHandle -ProcessHandle $child.ProcessHandle
        $launchOk = [bool]$arm1.Ok
        if ($launchOk) {
            [void][Mhp.Native.Win32]::ResumeThread($child.ThreadHandle)
            Write-Host "  结果:成功(承载 Job 接受了出生挂入;进程已恢复运行)" -ForegroundColor Green
        } else {
            $msg = Get-MhpAttachFailureMessage -Attach $arm1 -ProcessName 'cmd(出生)' -ProcessId $child.Pid -InJobProbe $bornInJob -BirthAttach
            Write-Host ("  结果:失败 → {0}" -f $msg) -ForegroundColor Red
        }

        # ---- 臂 2:重复挂入(臂 1 成功才有意义;相同 Job 再 Assign,MSDN:层级已含应成功)----
        $reassignOk = $null
        if ($launchOk) {
            Write-Host "`n[臂 2] 重复挂入:已被承载 Job 收编的进程再次 Assign 同一 Job(MSDN:应成功)" -ForegroundColor Cyan
            $arm2 = Add-MhpProcessHandleToJob -JobHandle $res.JobHandle -ProcessHandle $child.ProcessHandle
            $reassignOk = [bool]$arm2.Ok
            if ($reassignOk) {
                Write-Host "  结果:成功(重复挂入被接受)" -ForegroundColor Green
            } else {
                $msg = Get-MhpAttachFailureMessage -Attach $arm2 -ProcessName 'cmd(重复挂入)' -ProcessId $child.Pid
                Write-Host ("  结果:失败 → {0}" -f $msg) -ForegroundColor Red
            }
        }

        # ---- 臂 3:普通 Job 对照(Fix #13:解除"臂 1 成功才跑"门控)----
        # 臂 1 成功时测"普通 Job 能否嵌套承载 Job";臂 1 失败时(子进程仍挂起、未被
        # 任何 Job 收编)测"本控制台下普通空 Job 能否挂入"——环境对照。没有这个
        # 对照,"臂 1 失败"无法区分"分区绑定拒收"与"环境(父链 Job)拒收"。
        $nestedOk = $null
        Write-Host "`n[臂 3] 普通 Job 对照:另建普通空 Job(不绑分区)→ 挂入同一子进程" -ForegroundColor Cyan
        if ($launchOk) {
            Write-Host '  (臂 1 已成功:本臂测普通 Job 能否嵌套承载 Job)' -ForegroundColor DarkGray
        } else {
            Write-Host '  (臂 1 失败:本臂是环境对照——普通 Job 若也拒收,问题在父链/嵌套,与分区无关)' -ForegroundColor DarkGray
        }
        $plainJob = [Mhp.Native.Win32]::CreateJobObject([IntPtr]::Zero, $null)
        if ($plainJob -eq [IntPtr]::Zero) {
            $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            Write-Host ("  跳过:CreateJobObject 失败({0})" -f [System.ComponentModel.Win32Exception]::new($err).Message) -ForegroundColor Yellow
        } else {
            $arm3 = Add-MhpProcessHandleToJob -JobHandle $plainJob -ProcessHandle $child.ProcessHandle
            $nestedOk = [bool]$arm3.Ok
            if ($nestedOk) {
                $okTxt = $(if ($launchOk) { '普通 Job 可以嵌套承载 Job:分区绑定不是嵌套障碍' } else { '普通 Job 接受挂入——Job 机制正常,疑点收敛到承载 Job 的分区绑定(见臂 4)' })
                Write-Host ("  结果:成功({0})" -f $okTxt) -ForegroundColor Green
            } else {
                $msg = Get-MhpAttachFailureMessage -Attach $arm3 -ProcessName 'cmd(普通Job)' -ProcessId $child.Pid -InJobProbe $bornInJob
                Write-Host ("  结果:失败 → {0}" -f $msg) -ForegroundColor Red
            }
        }

        # ---- 臂 4:顺序实验(Fix #13 新增)——先收编后绑定 ----
        # Apply 的顺序是"建 Job→绑 class 43→挂进程";本臂反序:普通空 Job 先收编挂起
        # 子进程→成功后再绑 class 43→恢复→看分区统计。两步全绿 = 通道没死只是顺序
        # 反了;绑定被拒 = class 43 的 Job 在该内核上收不了/绑不了,通道不可用。
        $bindOk = $null
        $committedDeltaKB = $null
        Write-Host "`n[臂 4] 顺序实验(先收编后绑定):普通空 Job 挂入新子进程 → 成功后再绑 class 43 → 恢复 → 看分区统计" -ForegroundColor Cyan
        $child2 = Start-MhpChildProcess -TargetPath $cmdExe -Arguments '/k echo MhpDiagnoseArm4'
        $beforeStats = Get-MhpPartitionStats -PartitionHandle $opened.Partition
        $bindJob = [Mhp.Native.Win32]::CreateJobObject([IntPtr]::Zero, $null)
        if ($bindJob -eq [IntPtr]::Zero) {
            $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            Write-Host ("  跳过:CreateJobObject 失败({0})" -f [System.ComponentModel.Win32Exception]::new($err).Message) -ForegroundColor Yellow
        } else {
            $arm4a = Add-MhpProcessHandleToJob -JobHandle $bindJob -ProcessHandle $child2.ProcessHandle
            if (-not $arm4a.Ok) {
                $msg = Get-MhpAttachFailureMessage -Attach $arm4a -ProcessName 'cmd(臂4挂入)' -ProcessId $child2.Pid -InJobProbe $bornInJob
                Write-Host ("  第 1 步(普通 Job 收编)失败 → {0}" -f $msg) -ForegroundColor Red
            } else {
                Write-Host '  第 1 步(普通 Job 收编):成功' -ForegroundColor Green
                try {
                    Set-MhpJobPartition -JobHandle $bindJob -PartitionHandle $opened.Partition -PartitionId $stats.PartitionId
                    $bindOk = $true
                    Write-Host '  第 2 步(收编后绑 class 43):成功' -ForegroundColor Green
                    [void][Mhp.Native.Win32]::ResumeThread($child2.ThreadHandle)
                    Start-Sleep -Seconds 4
                    $afterStats = Get-MhpPartitionStats -PartitionHandle $opened.Partition
                    $committedDeltaKB = [double]$afterStats.CommittedKB - [double]$beforeStats.CommittedKB
                    if ([double]$committedDeltaKB -gt 0) {
                        $availDeltaKB = [uint64]([double]$beforeStats.AvailableKB - [double]$afterStats.AvailableKB)
                        Write-Host ("  第 3 步(分区统计证据):Committed 增 +{0:N0} KB / 可用减 {1:N0} KB——子进程确实在从本分区取页,反序通道全链路可用!" -f $committedDeltaKB, $availDeltaKB) -ForegroundColor Green
                    } else {
                        Write-Host '  第 3 步(分区统计证据):Committed 增量 0(cmd 空闲几乎不申请新页,不必然失败;以结论与真实负载为准)' -ForegroundColor Yellow
                    }
                } catch {
                    $bindOk = $false
                    Write-Host ("  第 2 步(收编后绑 class 43)失败 → {0}" -f $_.Exception.Message) -ForegroundColor Red
                }
            }
        }

        # ---- 臂 5(Fix #14):创建时刻入 Job(PROC_THREAD_ATTRIBUTE_JOB_LIST)----
        # MSDN 文档化属性(UpdateProcThreadAttribute,Windows 10+):lpValue=Job 句柄数组,
        # 内核在创建时刻直接收编,不经 AssignProcessToJobObject。臂 1/臂 4 已实测该
        # build"绑定的 Job 拒收 Assign、占用的 Job 拒绝被绑"后,这是最后一条挂载通道。
        $jobListOk = $null
        Write-Host "`n[臂 5] 创建时刻入 Job:带 JOB_LIST 属性创建挂起 cmd(目标=承载 Job,已绑 class 43)→ 断言归属 → 恢复 → 看分区统计" -ForegroundColor Cyan
        try {
            $child3 = Start-MhpChildProcessInJob -TargetPath $cmdExe -Arguments '/k echo MhpDiagnoseArm5' -JobHandle $res.JobHandle
            $inCarrier = Test-MhpProcessInSpecificJob -ProcessHandle $child3.ProcessHandle -JobHandle $res.JobHandle
            if ($inCarrier -ne $true) {
                $inTxt = $(if ($null -eq $inCarrier) { '探测失败' } else { 'False' })
                Write-Host ("  第 1 步(带属性创建):成功(PID {0});第 2 步(归属断言):IsProcessInJob(承载 Job)={1}——进程未真正进入承载 Job,不恢复" -f $child3.Pid, $inTxt) -ForegroundColor Red
                $jobListOk = $false
            } else {
                Write-Host ("  第 1 步(带属性创建):成功(PID {0});第 2 步(归属断言):IsProcessInJob(承载 Job)=True——创建时刻收编生效" -f $child3.Pid) -ForegroundColor Green
                $b5 = Get-MhpPartitionStats -PartitionHandle $opened.Partition
                [void][Mhp.Native.Win32]::ResumeThread($child3.ThreadHandle)
                Start-Sleep -Seconds 4
                $a5 = Get-MhpPartitionStats -PartitionHandle $opened.Partition
                $d5 = [double]$a5.CommittedKB - [double]$b5.CommittedKB
                $jobListOk = $true
                if ($d5 -gt 0) {
                    $avail5 = [double]$b5.AvailableKB - [double]$a5.AvailableKB
                    Write-Host ("  第 3 步(恢复+分区统计证据):Committed 增 +{0:N0} KB / 可用减 {1:N0} KB——子进程确实在从本分区取页,创建时刻入 Job 通道全链路可用!" -f $d5, $avail5) -ForegroundColor Green
                } else {
                    Write-Host '  第 3 步(恢复+分区统计证据):Committed 增量 0(cmd 空闲几乎不申请新页,不必然失败;归属断言已通过)' -ForegroundColor Yellow
                }
            }
        } catch {
            $jobListOk = $false
            Write-Host ("  第 1 步(带属性创建)失败 → {0}" -f $_.Exception.Message) -ForegroundColor Red
        }

        # ---- 结论矩阵 ----
        Write-Host "`n=== 结论 ===" -ForegroundColor Cyan
        Write-Host (Get-MhpDiagnoseConclusion -LaunchOk $launchOk -ReassignOk $reassignOk -NestedOk $nestedOk -SelfInJob $selfInJob -BornInJob $bornInJob -BindOk $bindOk -CommittedDeltaKB $committedDeltaKB -JobListOk $jobListOk)
    } finally {
        foreach ($c in @($child, $child2, $child3)) {
            if ($null -ne $c) {
                if ($c.ProcessHandle -ne [IntPtr]::Zero) { [void][Mhp.Native.Win32]::TerminateProcess($c.ProcessHandle, 0) }
                if ($c.ProcessHandle -ne [IntPtr]::Zero) { [void][Mhp.Native.Win32]::CloseHandle($c.ProcessHandle) }
                if ($c.ThreadHandle -ne [IntPtr]::Zero) { [void][Mhp.Native.Win32]::CloseHandle($c.ThreadHandle) }
            }
        }
        Write-Host '(实验子进程已终止清场。)' -ForegroundColor DarkGray
        foreach ($j in @($plainJob, $bindJob)) { if ($j -ne [IntPtr]::Zero) { Close-MhpHandle $j } }
        Close-MhpHandle $res.JobHandle
        Close-MhpHandle $opened.Partition
    }
}

function Get-MhpDiagnoseConclusion {
    <#
    .SYNOPSIS 环境探针 + 五臂结果 → 结论矩阵(纯逻辑,Linux 可测)。
    .DESCRIPTION
        输入语义:
          LaunchOk   出生挂入(SUSPENDED→Assign→Resume)是否被承载 Job(先绑 43)接受
          ReassignOk 同一承载 Job 重复挂入($null=未测;臂 1 成功才有意义)
          NestedOk   普通 Job 对照(臂 1 成功时=嵌套测试;失败时=环境对照;$null=未测)
          SelfInJob  本脚本进程是否已在 Job 中($null=探测失败)——父链收编证据
          BornInJob  挂起态子进程出生时是否已在 Job 中($null=探测失败)
          BindOk     臂 4"先收编后绑定"的 43 绑定($null=未测:挂入失败/中断)
          CommittedDeltaKB 臂 4 绑定后分区 Committed 增量($null=未测;>0=统计证据)
          JobListOk  臂 5"创建时刻入 Job(PROC_THREAD_ATTRIBUTE_JOB_LIST)"结果($null=未测:中断)
        组合 → 对应结论与可行动建议。臂 1 失败时不再直接宣判"通道不可用"——
        必须看臂 3(环境对照)、臂 4(反序)与臂 5(创建时刻)才能定性。
    #>
    param([bool]$LaunchOk, [object]$ReassignOk, [object]$NestedOk, [object]$SelfInJob, [object]$BornInJob, [object]$BindOk, [object]$CommittedDeltaKB, [object]$JobListOk)
    if (-not $LaunchOk) {
        if ($NestedOk -eq $false) {
            $chain = $(if ($SelfInJob -or $BornInJob) { '实测:本脚本进程/子进程出生即已在 Job 中(父链被收编——启动器/NSudo/容器的典型行为)。' } else { '未探到父链 Job 归属,但连普通空 Job 都拒收,指向同一环境问题。' })
            return ('[结论] 环境问题:本控制台下连普通空 Job 的挂入都被拒(错误 50)。' + $chain +
                '任何 Job 挂入都过不了嵌套关,与分区无关。对策:换干净控制台(普通管理员 PowerShell,不经 NSudo/启动器/容器)重跑 -Mode Diagnose 复核;Watch/Launch 同样要换环境。')
        }
        if ($NestedOk -eq $null) {
            return '[结论] 臂 1 失败且臂 3 环境对照未完成(CreateJobObject 失败/中断);请把完整输出发回分析。'
        }
        if ($BindOk -eq $true) {
            $evidence = $(if ($null -ne $CommittedDeltaKB -and [double]$CommittedDeltaKB -gt 0) { ('分区统计已证实子进程从本分区取页(Committed 增 +{0:N0} KB),反序通道全链路可用。' -f [double]$CommittedDeltaKB) } else { '分区统计暂未见增长(cmd 空闲几乎不取新页,不必然失败)。' })
            $extra = $(if ($JobListOk -eq $true) { '臂 5 亦全绿,创建时刻通道双保险可用。' } else { '' })
            return ('[结论] 顺序根因:该 build 上"先绑 class 43 再挂进程"的承载 Job 拒收进程(错误 50),但"先收编后绑定"两步全绿——分区挂载通道没有关闭,只是顺序反了。' + $evidence + $extra +
                '下一步:把完整输出发回,我把 Apply/Launch/Watch 改成先挂后绑顺序,通道即通。')
        }
        if ($BindOk -eq $false) {
            if ($JobListOk -eq $true) {
                return ('[结论] 该 build 上 Assign 通道与"先收编后绑定"反序通道都被拒(错误 50),但创建时刻入 Job(PROC_THREAD_ATTRIBUTE_JOB_LIST)两步全绿——分区挂载通道可用,且 Launch 已内置此属性作为自动后备:直接跑 -Mode Launch 即可出生挂入,无需其他操作。')
            }
            if ($JobListOk -eq $false) {
                return ('[结论] 三条路全拒:绑定的 Job 拒收 Assign(臂 1)、占用的 Job 拒绝被绑(臂 4)、创建时刻入 Job 也被拒(臂 5)——Job43 挂载通道在该内核不可用,进程无法挂入分区。请把完整输出(含臂 5 的具体错误码)发回进一步分析。')
            }
            return '[结论] 臂 4 两种顺序均被拒,臂 5 未完成(中断);请把完整输出发回分析。'
        }
        if ($JobListOk -eq $true) {
            return ('[结论] 臂 4 未完成但臂 5(创建时刻入 Job)两步全绿——分区挂载通道可用,Launch 已内置 JOB_LIST 后备:直接跑 -Mode Launch 即可。')
        }
        return '[结论] 臂 1 失败、臂 3 成功,但臂 4/5 未完成;请把完整输出发回分析。'
    }
    if ($null -eq $ReassignOk -and $null -eq $NestedOk) {
        return '[结论] 出生挂入成功;臂 2/3 未执行(异常中断)。请重跑 -Mode Diagnose。'
    }
    if ($ReassignOk -eq $true -and $NestedOk -eq $true) {
        return ('[结论] 承载 Job 接受出生挂入、重复挂入与被普通 Job 嵌套——Job 机制本身完全正常;' +
            '你遇到的挂入失败(错误 50)根因是"目标进程已被其他 Job 收编"(启动器/容器/NSudo 等),' +
            '承载 Job 无法与之形成有效层级(MSDN 嵌套规则)。对策:用 -Mode Launch 从本脚本启动目标程序' +
            '(出生挂入绕开竞态),或让目标程序不经其他 Job 启动。')
    }
    if ($ReassignOk -eq $false) {
        return ('[结论] 同一承载 Job 的重复挂入也被拒——"已在 Job 中"本身即被该内核拒绝(非典型;' +
            'MSDN 预期层级已含应成功)。请把本输出发回进一步分析。')
    }
    if ($NestedOk -eq $false) {
        return ('[结论] 普通 Job 嵌套承载 Job 被拒(错误 50):绑定了内存分区(class 43)的 Job 不可被嵌套;' +
            '事后挂入对该 build 不可用。对策:只用 -Mode Launch 出生挂入通道;' +
            'Watch 可继续运行,但对已属于其他 Job 的进程会如实报错。')
    }
    return ('[结论] 出生挂入成功,臂 2/3 结果组合未见典型模式;请把本输出发回进一步分析。' +
        $(if ($null -ne $ReassignOk) { " ReassignOk=$ReassignOk;" } else { '' }) +
        $(if ($null -ne $NestedOk) { " NestedOk=$NestedOk。" } else { ' NestedOk 未测。' }))
}

# ===========================================================================
# SelfTest:纯逻辑单元测试(不触达任何 Windows API)
# ===========================================================================

function Invoke-MhpSelfTest {
    $script:MhpPass = 0
    $script:MhpFail = 0
    function Assert-Mhp([string]$Label, [scriptblock]$Block) {
        try {
            $r = & $Block
            if (($r -is [bool]) -and (-not $r)) { throw '返回 false' }
        } catch {
            Write-Host "  [FAIL] $Label :: $($_.Exception.Message)" -ForegroundColor Red
            $script:MhpFail++
            return
        }
        Write-Host "  [PASS] $Label" -ForegroundColor Green
        $script:MhpPass++
    }

    Write-Host "`n== 页数换算 ==" -ForegroundColor Cyan
    Assert-Mhp 'ConvertTo-MhpPageCount: 100MB@4096 = 25600 页' { (ConvertTo-MhpPageCount -Megabytes 100 -PageSize 4096) -eq 25600 }
    Assert-Mhp 'ConvertTo-MhpPageCount: 0 → 0' { (ConvertTo-MhpPageCount -Megabytes 0) -eq 0 }
    Assert-Mhp 'ConvertTo-MhpPageCount: 负数 → 0' { (ConvertTo-MhpPageCount -Megabytes -5) -eq 0 }
    Assert-Mhp 'ConvertTo-MhpPageCount: PageSize=0 → 0' { (ConvertTo-MhpPageCount -Megabytes 100 -PageSize 0) -eq 0 }
    Assert-Mhp 'ConvertTo-MhpPageCount: 100MB@2MB大页 = 50 页' { (ConvertTo-MhpPageCount -Megabytes 100 -PageSize 2097152) -eq 50 }

    Write-Host "`n== UIntPtr 封送换算链(用户实测崩溃路径的回归)== " -ForegroundColor Cyan
    # Windows 上 QueryConfiguration 返回的 UIntPtr 字段,经 ConvertTo-MhpU64 → KB 全链路
    $upPages = [UIntPtr]::new([uint64]8344623)  # 用户机器真实物理页数(32GB)
    Assert-Mhp 'ConvertTo-MhpU64: UIntPtr → uint64(崩溃路径)' { (ConvertTo-MhpU64 $upPages) -eq 8344623 }
    Assert-Mhp 'ConvertTo-MhpU64: $null → 0' { (ConvertTo-MhpU64 $null) -eq 0 }
    Assert-Mhp 'ConvertTo-MhpU64: uint64 直传' { (ConvertTo-MhpU64 ([uint64]77)) -eq 77 }
    Assert-Mhp 'ConvertTo-MhpU64: IntPtr(84) → 84(Fix #8 用户崩溃原值)' { (ConvertTo-MhpU64 ([IntPtr]::new([int64]84))) -eq 84 }
    Assert-Mhp 'ConvertTo-MhpU64: IntPtr::Zero → 0' { (ConvertTo-MhpU64 ([IntPtr]::Zero)) -eq 0 }
    Assert-Mhp 'ConvertTo-MhpU64: 大句柄值 IntPtr → uint64' { (ConvertTo-MhpU64 ([IntPtr]::new([int64]0x7FFFFFFFFF))) -eq [uint64]0x7FFFFFFFFF }
    Assert-Mhp 'ConvertTo-MhpU64: Int64(JSON 往返型) → uint64' { (ConvertTo-MhpU64 ([int64]0x5566)) -eq 0x5566 }
    Assert-Mhp 'UIntPtr 换算链: 8344623 页 × 4KB → 32596.18MB' {
        $kb = [uint64]([double](ConvertTo-MhpU64 $upPages) * ([double]4096/1KB))
        ([math]::Round($kb/1KB, 2)) -eq 32596.18
    }

    Write-Host "`n== 大小格式化 ==" -ForegroundColor Cyan
    Assert-Mhp 'ConvertTo-MhpSizeString: 25600 页 = 100.00 MB' { (ConvertTo-MhpSizeString -Pages 25600 -PageSize 4096) -match '^100\.00 MB' }
    Assert-Mhp 'ConvertTo-MhpSizeString: GiB 分支' { (ConvertTo-MhpSizeString -Pages 262144 -PageSize 4096) -match 'GiB' }

    Write-Host "`n== 系统版本与挂载通道 ==" -ForegroundColor Cyan
    Assert-Mhp '通道:1507(10240) → Legacy76' { (Select-MhpAttachChannel -Build 10240) -eq 'Legacy76' }
    Assert-Mhp '通道:1511(10586) → Legacy76' { (Select-MhpAttachChannel -Build 10586) -eq 'Legacy76' }
    Assert-Mhp '通道:1607(14393) → Legacy76' { (Select-MhpAttachChannel -Build 14393) -eq 'Legacy76' }
    Assert-Mhp '通道:1703(15063) → Job43' { (Select-MhpAttachChannel -Build 15063) -eq 'Job43' }
    Assert-Mhp '通道:1709(16299) → Job43' { (Select-MhpAttachChannel -Build 16299) -eq 'Job43' }
    Assert-Mhp '通道:22H2(19045) → Job43' { (Select-MhpAttachChannel -Build 19045) -eq 'Job43' }
    Assert-Mhp '通道:24H2(26100) → Job43' { (Select-MhpAttachChannel -Build 26100) -eq 'Job43' }
    Assert-Mhp '通道:未知 build(0) → None' { (Select-MhpAttachChannel -Build 0) -eq 'None' }

    Write-Host "`n== 规则匹配 ==" -ForegroundColor Cyan
    $rule1 = [pscustomobject]@{ Match = 'ProcessName'; Pattern = 'game*' }
    $rule2 = [pscustomobject]@{ Match = 'Path'; Pattern = 'D:\Games\*' }
    Assert-Mhp '规则:ProcessName game* 命中 game_app.exe' { Test-MhpRuleMatch -Rule $rule1 -ProcessName 'game_app.exe' -Path 'C:\x\game_app.exe' -CommandLine '' }
    Assert-Mhp '规则:忽略大小写(game* 命中 GAME_X.EXE)' { Test-MhpRuleMatch -Rule $rule1 -ProcessName 'GAME_X.EXE' -Path '' -CommandLine '' }
    Assert-Mhp '规则:ProcessName game* 不命中 notepad.exe' { -not (Test-MhpRuleMatch -Rule $rule1 -ProcessName 'notepad.exe' -Path '' -CommandLine '') }
    Assert-Mhp '规则:Path 前缀命中' { Test-MhpRuleMatch -Rule $rule2 -ProcessName 'x' -Path 'D:\Games\Cyberpunk2077.exe' -CommandLine '' }
    Assert-Mhp '规则:Path 不命中其他盘' { -not (Test-MhpRuleMatch -Rule $rule2 -ProcessName 'x' -Path 'C:\Games\a.exe' -CommandLine '') }
    Assert-Mhp '规则:null → false' { -not (Test-MhpRuleMatch -Rule $null -ProcessName 'a' -Path 'b' -CommandLine 'c') }
    Assert-Mhp '规则:缺 Pattern 属性 → false' { -not (Test-MhpRuleMatch -Rule ([pscustomobject]@{ Match = 'ProcessName' }) -ProcessName 'a' -Path '' -CommandLine '') }
    Assert-Mhp '规则:空 Pattern → false' { -not (Test-MhpRuleMatch -Rule ([pscustomobject]@{ Match = 'ProcessName'; Pattern = '' }) -ProcessName 'a' -Path '' -CommandLine '') }
    Assert-Mhp '规则:未知 Match 类型 → false' { -not (Test-MhpRuleMatch -Rule ([pscustomobject]@{ Match = 'Bogus'; Pattern = '*' }) -ProcessName 'a' -Path '' -CommandLine '') }
    $rules = @($rule1, $rule2)
    Assert-Mhp 'AnyRule:任一命中' { Test-MhpAnyRuleMatch -Rules $rules -ProcessName 'game_x.exe' -Path '' -CommandLine '' }
    Assert-Mhp 'AnyRule:Path 规则命中' { Test-MhpAnyRuleMatch -Rules $rules -ProcessName 'a.exe' -Path 'D:\Games\a.exe' -CommandLine '' }
    Assert-Mhp 'AnyRule:全部不命中' { -not (Test-MhpAnyRuleMatch -Rules $rules -ProcessName 'a.exe' -Path 'C:\b\a.exe' -CommandLine '') }
    Assert-Mhp 'AnyRule:空规则集 → false' { -not (Test-MhpAnyRuleMatch -Rules @() -ProcessName 'a' -Path '' -CommandLine '') }
    Assert-Mhp 'AnyRule:null 规则集 → false' { -not (Test-MhpAnyRuleMatch -Rules $null -ProcessName 'a' -Path '' -CommandLine '') }

    Write-Host "`n== 批次切分 ==" -ForegroundColor Cyan
    Assert-Mhp '批次:100000 页,批 16384 → 7 批(末批 1696)' {
        $b = @(Split-MhpBatches -TotalPages 100000 -MaxBatchPages 16384)
        ($b.Count -eq 7) -and ($b[0] -eq 16384) -and ($b[6] -eq 1696) -and (($b | Measure-Object -Sum).Sum -eq 100000)
    }
    Assert-Mhp '批次:0 页 → 空' { (@(Split-MhpBatches -TotalPages 0 -MaxBatchPages 100)).Count -eq 0 }
    Assert-Mhp '批次:小于批大小 → 1 批' { (@(Split-MhpBatches -TotalPages 5 -MaxBatchPages 100))[0] -eq 5 }
    Assert-Mhp '批次:MaxBatchPages=0 → 默认 16384' {
        $b = @(Split-MhpBatches -TotalPages 20000 -MaxBatchPages 0)
        ($b.Count -eq 2) -and ($b[0] -eq 16384) -and ($b[1] -eq 3616)
    }

    Write-Host "`n== 安全守卫 ==" -ForegroundColor Cyan
    Assert-Mhp '守卫:可用页高于下限 → 放行' { Test-MhpSafetyGuard -SystemAvailablePages 100000 -MinSystemAvailablePages 50000 }
    Assert-Mhp '守卫:可用页低于下限 → 拦截' { -not (Test-MhpSafetyGuard -SystemAvailablePages 40000 -MinSystemAvailablePages 50000) }
    Assert-Mhp '守卫:可用页等于下限 → 拦截(严格大于)' { -not (Test-MhpSafetyGuard -SystemAvailablePages 50000 -MinSystemAvailablePages 50000) }
    Assert-Mhp '守卫:下限 0 → 恒放行' { Test-MhpSafetyGuard -SystemAvailablePages 1 -MinSystemAvailablePages 0 }

    Write-Host "`n== 配置校验 ==" -ForegroundColor Cyan
    $tmp = New-TemporaryFile
    try {
        $good = @'
{
  "Safety": { "MinSystemAvailableMB": 512, "MaxSystemReservePercent": 60 },
  "Partitions": [
    { "Name": "Game", "ReserveMB": 1024,
      "Rules": [ { "Match": "ProcessName", "Pattern": "cyberpunk*" } ] },
    { "Name": "VM", "ReserveMB": 2048,
      "Rules": [ { "Match": "Path", "Pattern": "D:\\VM\\*" } ] }
  ]
}
'@
        $good | Set-Content -LiteralPath $tmp -Encoding UTF8
        $cfgGood = Read-MhpConfig -Path $tmp
        $errs = @(Test-MhpConfig -Config $cfgGood)
        Assert-Mhp '配置:合法配置 0 错误' { $errs.Count -eq 0 }
        if ($errs.Count -gt 0) { Write-Host "   实际错误: $($errs -join '; ')" -ForegroundColor Yellow }

        $bad1 = '{ "Partitions": [ { "Name": "A", "ReserveMB": 0 } ] }'
        $bad1 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs1 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:ReserveMB=0 被拒绝' { $errs1.Count -gt 0 -and ($errs1 -join ';') -match 'ReserveMB' }

        $bad1b = '{ "Partitions": [ { "Name": "A", "ReserveMB": 8 } ] }'
        $bad1b | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs1b = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:ReserveMB<16 被拒绝' { $errs1b.Count -gt 0 -and ($errs1b -join ';') -match '过小' }

        $bad2 = '{ "Partitions": [ { "Name": "A", "ReserveMB": 100 }, { "Name": "A", "ReserveMB": 100 } ] }'
        $bad2 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs2 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:重名分区被拒绝' { $errs2.Count -gt 0 -and ($errs2 -join ';') -match '重复' }

        $bad4 = '{ "Partitions": [ { "Name": "A", "ReserveMB": 100, "Rules": [ { "Match": "Bogus", "Pattern": "x" } ] } ] }'
        $bad4 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs4 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:非法 Match 类型被拒绝' { $errs4.Count -gt 0 }

        $bad5 = '{ "Partitions": [ { "Name": "A", "ReserveMB": 100, "Rules": [ { "Match": "ProcessName", "Pattern": "" } ] } ] }'
        $bad5 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs5 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:空 Pattern 被拒绝' { $errs5.Count -gt 0 }

        $bad6 = '{ "Safety": { "MaxSystemReservePercent": 95 }, "Partitions": [ { "Name": "A", "ReserveMB": 100 } ] }'
        $bad6 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs6 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:MaxSystemReservePercent>90 被拒绝' { $errs6.Count -gt 0 -and ($errs6 -join ';') -match 'MaxSystemReservePercent' }

        $bad7 = '{ "Partitions": [] }'
        $bad7 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs7 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:空 Partitions 被拒绝' { $errs7.Count -gt 0 }

        $bad8 = '{ }'
        $bad8 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $errs8 = @(Test-MhpConfig -Config (Read-MhpConfig -Path $tmp))
        Assert-Mhp '配置:缺少 Partitions 字段被拒绝' { $errs8.Count -gt 0 -and ($errs8 -join ';') -match 'Partitions' }

        $bad9 = '{ not json }'
        $bad9 | Set-Content -LiteralPath $tmp -Encoding UTF8
        $threw = $false
        try { Read-MhpConfig -Path $tmp | Out-Null } catch { $threw = $true }
        Assert-Mhp '配置:非法 JSON 抛异常' { $threw }
    } finally {
        Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    }

    Write-Host "`n== 分区对象命名 ==" -ForegroundColor Cyan
    Assert-Mhp '命名:合法名保留' { (Get-MhpConfigPartitionName -Name 'Game') -eq '\KernelObjects\MhpPartition_Game' }
    Assert-Mhp '命名:非法字符替换为下划线' { (Get-MhpConfigPartitionName -Name 'My Game#1') -eq '\KernelObjects\MhpPartition_My_Game_1' }

    Write-Host "`n== 状态持久化往返 ==" -ForegroundColor Cyan
    Assert-Mhp '状态:Save/Load 往返一致' {
        $s = [pscustomobject]@{ AppliedAt = '2026-12-13T00:00:00'; Partitions = @([pscustomobject]@{ Name = 'X'; NtName = '\KernelObjects\MhpPartition_X' }) }
        Save-MhpState -State $s
        $back = Load-MhpState
        ($null -ne $back) -and (@($back.Partitions).Count -eq 1) -and ($back.Partitions[0].Name -eq 'X')
    }
    Assert-Mhp '状态:Load 后可再次覆盖' {
        Save-MhpState -State ([pscustomobject]@{ AppliedAt = $null; Partitions = @() })
        $back = Load-MhpState
        ($null -ne $back) -and (@($back.Partitions).Count -eq 0)
    }

    Write-Host "`n== 句柄交接单协议(Fix #7 核心)==" -ForegroundColor Cyan
    $handoffPath = Get-MhpKeepPath -Handoff
    if (Test-Path -LiteralPath $handoffPath) { Remove-Item -LiteralPath $handoffPath -Force }
    Assert-Mhp '交接单:写入+读回往返(真路径)' {
        $entries = @(
            [pscustomobject]@{ Name = 'Game'; PartitionHandle = [uint64]0x1A2B; JobHandle = [uint64]0x3C4D }
            [pscustomobject]@{ Name = 'VM'; PartitionHandle = [uint64]0x5566; JobHandle = [uint64]0 }
        )
        [void](Write-MhpKeepHandoff -Entries $entries -ForPid 9999 -ChildPid 8888)
        $back = Read-MhpKeepHandoff
        ($null -ne $back) -and ($back.ForPid -eq 9999) -and ($back.ChildPid -eq 8888) -and (@($back.Partitions).Count -eq 2) `
            -and ([uint64]$back.Partitions[0].PartitionHandle -eq [uint64]0x1A2B) `
            -and ([uint64]$back.Partitions[1].JobHandle -eq 0)
    }
    Assert-Mhp '交接单:缺 ChildPid 被拒绝(句柄值归属不明,Fix #9)' {
        $entries = @([pscustomobject]@{ Name = 'Game'; PartitionHandle = [uint64]0x1A2B; JobHandle = [uint64]0x3C4D })
        $threw = $false
        try { [void](Write-MhpKeepHandoff -Entries $entries -ForPid 9999) } catch { $threw = $true }
        $threw
    }
    Assert-Mhp '交接单:IntPtr 句柄值入参 → 写入+读回(Fix #8 用户崩溃路径)' {
        # Apply 实测:DuplicateHandle 返回的子进程侧句柄是 IntPtr(值 84),
        # 旧版 [uint64]$partInChild 直转必抛 "Cannot convert IntPtr to UInt64"。
        $entries = @(
            [pscustomobject]@{ Name = 'Game'; PartitionHandle = [IntPtr]::new([int64]84); JobHandle = [IntPtr]::new([int64]336) }
        )
        [void](Write-MhpKeepHandoff -Entries $entries -ForPid 1234 -ChildPid 5678)
        $back = Read-MhpKeepHandoff
        ($null -ne $back) -and ($back.ChildPid -eq 5678) -and (@($back.Partitions).Count -eq 1) `
            -and ((ConvertTo-MhpU64 $back.Partitions[0].PartitionHandle) -eq 84) `
            -and ((ConvertTo-MhpU64 $back.Partitions[0].JobHandle) -eq 336)
    }
    Assert-Mhp '交接单:句柄为 0 的条目被拒绝(防止静默丢分区)' {
        $bad = @([pscustomobject]@{ Name = 'X'; PartitionHandle = [uint64]0; JobHandle = [uint64]0 })
        $threw = $false
        try { [void](Write-MhpKeepHandoff -Entries $bad -ForPid 1 -ChildPid 2) } catch { $threw = $true }
        $threw
    }
    Assert-Mhp '交接单:缺 Name 被拒绝' {
        $bad = @([pscustomobject]@{ PartitionHandle = [uint64]5; JobHandle = [uint64]6 })
        $threw = $false
        try { [void](Write-MhpKeepHandoff -Entries $bad -ForPid 1 -ChildPid 2) } catch { $threw = $true }
        $threw
    }
    Assert-Mhp '交接单:空列表被拒绝' {
        $threw = $false
        try { [void](Write-MhpKeepHandoff -Entries @() -ForPid 1 -ChildPid 2) } catch { $threw = $true }
        $threw
    }
    Assert-Mhp '交接单:损坏 JSON → null(不抛)' {
        'garbage' | Set-Content -LiteralPath $handoffPath -Encoding UTF8
        ($null -eq (Read-MhpKeepHandoff))
    }
    Assert-Mhp '交接单:文件不存在 → null' {
        Remove-Item -LiteralPath $handoffPath -Force
        ($null -eq (Read-MhpKeepHandoff))
    }
    if (Test-Path -LiteralPath $handoffPath) { Remove-Item -LiteralPath $handoffPath -Force }

    Write-Host "`n== 挂入失败诊断(Fix #10/#11)==" -ForegroundColor Cyan
    Assert-Mhp '挂入失败文案:OpenProcess 阶段(错误 5)→ 指出受保护/SeDebugPrivilege,不猜 Job' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'OpenProcess'; Error = 5 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName 'Enable' -ProcessId 9984
        ($msg -like '*打不开进程 Enable*') -and ($msg -like '*SeDebugPrivilege*') -and ($msg -notlike '*其他 Job*')
    }
    Assert-Mhp '挂入失败文案:OpenProcess 阶段(其他错误码)→ 带真实错误码' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'OpenProcess'; Error = 87 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName 'Enable' -ProcessId 9984
        ($msg -like '*打不开进程 Enable*9984*') -and ($msg -like '*错误码 87*')
    }
    Assert-Mhp '挂入失败文案:Assign+50 且实测已在 Job → 指出收编与 Launch 对策' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 50 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName 'Enable' -ProcessId 9984 -InJobProbe $true
        ($msg -like '*已被其他 Job 收编*') -and ($msg -like '*Launch*') -and ($msg -like '*Enable*9984*')
    }
    Assert-Mhp '挂入失败文案:Assign+50 且实测不在 Job → 指出内核拒绝事后挂入,建议 Launch+Diagnose' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 50 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName '1234' -ProcessId 952 -InJobProbe $false
        ($msg -like '*不在任何 Job*') -and ($msg -like '*Launch*') -and ($msg -like '*Diagnose*')
    }
    Assert-Mhp '挂入失败文案:Assign+50 探测不可用 → 建议 Diagnose 五臂实验' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 50 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName '1234' -ProcessId 952 -InJobProbe $null
        ($msg -like '*Diagnose*') -and ($msg -like '*1234*952*')
    }
    Assert-Mhp '挂入失败文案:Assign+5(无探测)→ 受保护进程/权限,不提嵌套' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 5 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName '1234' -ProcessId 952
        ($msg -like '*AssignProcessToJobObject*') -and ($msg -like '*1234*952*') -and ($msg -like '*受保护*') -and ($msg -notlike '*Diagnose*')
    }
    Assert-Mhp '挂入失败文案:Assign 未知错误码 → 带真实错误码不猜测' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 87 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName '1234' -ProcessId 952
        ($msg -like '*AssignProcessToJobObject*') -and ($msg -like '*错误码 87*') -and ($msg -notlike '*Diagnose*') -and ($msg -notlike '*Launch*')
    }

    Write-Host "`n== 挂入失败诊断·出生挂入语境(Fix #13)==" -ForegroundColor Cyan
    Assert-Mhp '出生文案:Assign+50 且出生即继承父链 Job → 指向换干净控制台,不循环建议 Launch' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 50 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName 'Enable' -ProcessId 6460 -InJobProbe $true -BirthAttach
        ($msg -like '*出生即已在 Job*') -and ($msg -like '*干净控制台*') -and ($msg -notlike '*改用 -Mode Launch*')
    }
    Assert-Mhp '出生文案:Assign+50 且不在任何 Job → 指向 JOB_LIST 后备通道,不循环建议 Launch' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 50 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName 'Enable' -ProcessId 6460 -InJobProbe $false -BirthAttach
        ($msg -like '*不在任何 Job*') -and ($msg -like '*JOB_LIST*后备*') -and ($msg -like '*臂 5*') -and ($msg -notlike '*改用 -Mode Launch*')
    }
    Assert-Mhp '出生文案:Assign+50 探测不可用 → 建议 Diagnose 五臂对照' {
        $r = [pscustomobject]@{ Ok = $false; Stage = 'Assign'; Error = 50 }
        $msg = Get-MhpAttachFailureMessage -Attach $r -ProcessName 'Enable' -ProcessId 6460 -BirthAttach
        ($msg -like '*出生挂入被拒*') -and ($msg -like '*五臂对照*') -and ($msg -notlike '*改用 -Mode Launch*')
    }

    Write-Host "`n== Diagnose 结论矩阵(Fix #11/#13)==" -ForegroundColor Cyan
    Assert-Mhp '结论矩阵:臂 1+3 失败 → 环境问题(父链收编),对策换干净控制台' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $false -SelfInJob $true -BornInJob $true -BindOk $null -CommittedDeltaKB $null
        ($c -like '*环境问题*') -and ($c -like '*普通空 Job*') -and ($c -like '*干净控制台*') -and ($c -like '*父链被收编*')
    }
    Assert-Mhp '结论矩阵:臂 1+3 失败且未探到归属 → 仍判环境问题(证据措辞不同)' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $false -SelfInJob $null -BornInJob $null -BindOk $null -CommittedDeltaKB $null
        ($c -like '*环境问题*') -and ($c -like '*未探到父链 Job 归属*')
    }
    Assert-Mhp '结论矩阵:臂 1 失败+臂 3 成功+臂 4 反序全绿+增量>0 → 顺序根因+统计证据' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $true -CommittedDeltaKB 2048
        ($c -like '*顺序根因*') -and ($c -like '*先收编后绑定*') -and ($c -like '*Committed 增*KB*') -and ($c -like '*顺序反了*')
    }
    Assert-Mhp '结论矩阵:臂 1 失败+臂 3 成功+臂 4 反序全绿但无增量 → 顺序根因(不必然失败)' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $true -CommittedDeltaKB 0
        ($c -like '*顺序根因*') -and ($c -like '*不必然失败*')
    }
    Assert-Mhp '结论矩阵:臂 1 失败+臂 3 成功+臂 4/5 全拒 → 三条路全拒,要求发回臂 5 错误码' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $false -CommittedDeltaKB $null -JobListOk $false
        ($c -like '*三条路全拒*') -and ($c -like '*不可用*') -and ($c -like '*臂 5*错误码*')
    }
    Assert-Mhp '结论矩阵:臂 1/4 被拒+臂 5 全绿 → 通道可用,Launch 已内置后备直接跑' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $false -CommittedDeltaKB $null -JobListOk $true
        ($c -like '*创建时刻入 Job*') -and ($c -like '*Launch 已内置*后备*') -and ($c -like '*直接跑 -Mode Launch*')
    }
    Assert-Mhp '结论矩阵:臂 4 未完成+臂 5 全绿 → 通道可用直接跑 Launch' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $null -CommittedDeltaKB $null -JobListOk $true
        ($c -like '*臂 5*全绿*') -and ($c -like '*直接跑 -Mode Launch*')
    }
    Assert-Mhp '结论矩阵:臂 4 被拒+臂 5 未完成 → 要求发回' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $false -CommittedDeltaKB $null -JobListOk $null
        ($c -like '*臂 5 未完成*') -and ($c -like '*发回*')
    }
    Assert-Mhp '结论矩阵:臂 4 全绿+臂 5 亦绿 → 顺序根因+双保险措辞' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $true -CommittedDeltaKB 2048 -JobListOk $true
        ($c -like '*顺序根因*') -and ($c -like '*双保险*')
    }
    Assert-Mhp '结论矩阵:臂 1 失败+臂 3 未完成 → 要求发回' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $null -SelfInJob $null -BornInJob $null -BindOk $null -CommittedDeltaKB $null
        ($c -like '*臂 3*未完成*') -and ($c -like '*发回*')
    }
    Assert-Mhp '结论矩阵:臂 1 失败+臂 3 成功+臂 4/5 未完成 → 要求发回' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $false -ReassignOk $null -NestedOk $true -SelfInJob $false -BornInJob $false -BindOk $null -CommittedDeltaKB $null
        ($c -like '*臂 4/5 未完成*') -and ($c -like '*发回*')
    }
    Assert-Mhp '结论矩阵:臂 1 成功 + 臂 2/3 成功 → 根因=目标已被其他 Job 收编,对策 Launch' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $true -ReassignOk $true -NestedOk $true
        ($c -like '*已被其他 Job 收编*') -and ($c -like '*Launch*') -and ($c -like '*嵌套规则*')
    }
    Assert-Mhp '结论矩阵:臂 2 失败 → "已在 Job 中"被拒,要求发回' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $true -ReassignOk $false -NestedOk $true
        ($c -like '*重复挂入也被拒*') -and ($c -like '*发回*')
    }
    Assert-Mhp '结论矩阵:臂 3 失败 → 分区 Job 不可嵌套,对策只用 Launch' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $true -ReassignOk $true -NestedOk $false
        ($c -like '*不可被嵌套*') -and ($c -like '*Launch*') -and ($c -like '*事后挂入*')
    }
    Assert-Mhp '结论矩阵:臂 1 成功但臂 2/3 未测 → 提示重跑' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $true -ReassignOk $null -NestedOk $null
        $c -like '*重跑*'
    }
    Assert-Mhp '结论矩阵:非典型组合 → 要求发回并带两臂结果值' {
        $c = Get-MhpDiagnoseConclusion -LaunchOk $true -ReassignOk $true -NestedOk $null
        ($c -like '*发回*') -and ($c -like '*ReassignOk=True*') -and ($c -like '*NestedOk 未测*')
    }

    Write-Host "`n==================================" -ForegroundColor Cyan
    Write-Host ("SelfTest 结果:{0} 通过,{1} 失败" -f $script:MhpPass, $script:MhpFail) -ForegroundColor $(if ($script:MhpFail -eq 0) { 'Green' } else { 'Red' })
    if ($script:MhpFail -gt 0) { exit 1 }
}

# ===========================================================================
# 入口
# ===========================================================================

switch ($Mode) {
    'SelfTest' {
        Invoke-MhpSelfTest
        return
    }
    default {
        # 先做能做的(配置读取与校验),再检查平台 —— 让用户尽早看到配置错误
        $cfg = Read-MhpConfig -Path $Config
        $errs = @(Test-MhpConfig -Config $cfg)
        if ($errs.Count -gt 0) {
            Write-Host '配置校验失败:' -ForegroundColor Red
            $errs | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
            exit 1
        }
        if (-not (Test-MhpIsWindows)) {
            throw "当前环境不是 Windows;Mode=$Mode 需要在 Windows 10 1507+ 上运行(其中 Apply/Watch/Undo/Launch/Diagnose 需管理员)。SelfTest 模式可跨平台运行。"
        }
        if ($Mode -in 'Apply', 'Watch', 'Undo', 'Keep', 'Launch', 'Diagnose') {
            $admin = $false
            try {
                $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
                $admin = (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
            } catch { }
            if (-not $admin) {
                throw "Mode=$Mode 需要管理员权限的 PowerShell。"
            }
        }
        switch ($Mode) {
            'Apply' {
                if ($Force -or $PSCmdlet.ShouldProcess('系统物理内存', '按配置创建/划入内存分区')) {
                    Invoke-MhpApply -Config $cfg -ConfigFile $Config
                }
            }
            'Keep' {
                # 内部模式:锚定进程本体。正常由 Apply 拉起;手动运行无害(重新锚定既有分区)。
                Write-Warning "-Mode Keep 是内部锚定进程,由 Apply 自动拉起,请勿手动运行(手动运行只会重新锚定既有分区)。"
                Invoke-MhpKeep -Config $cfg
            }
            'Watch' {
                Invoke-MhpWatch -Config $cfg -IntervalSeconds $WatchIntervalSeconds
            }
            'Launch' {
                if ($Force -or $PSCmdlet.ShouldProcess("$LaunchTargetPath $LaunchArguments", '出生挂入:挂起创建→挂入分区承载 Job→恢复运行')) {
                    Invoke-MhpLaunch -Config $cfg -TargetPath $LaunchTargetPath -Arguments $LaunchArguments -PartitionName $LaunchPartitionName
                }
            }
            'Diagnose' {
                Invoke-MhpDiagnose -Config $cfg -TargetPid $DiagnoseTargetPid -PartitionName $DiagnosePartitionName
            }
            'Status' {
                Invoke-MhpStatus -Config $cfg
            }
            'Undo' {
                if ($Force -or $PSCmdlet.ShouldProcess('内存分区', '归还物理页并撤销分区')) {
                    Invoke-MhpUndo -Config $cfg -KillJobs ([bool]$KillJobs)
                }
            }
        }
    }
}
