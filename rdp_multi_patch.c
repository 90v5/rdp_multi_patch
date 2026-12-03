/*
 * rdp_multi_patch.c
 *
 * 开机自动给 TermService 进程内的 termsrv.dll 打内存补丁，
 * 关闭 “限制每个用户只能使用一个远程桌面服务会话”(fSingleSessionPerUser)，
 * 使同一个账号可以同时登录多个 RDP 会话。
 *
 * 只改内存、不改磁盘文件 —— termsrv.dll 的 Authenticode 签名保持不变。
 *
 * 目标版本: 10.0.17763.3469 (x64)
 *   1) CSessionArbitrationHelper::IsSingleSessionPerUserEnabled
 *        RVA 0x000D080 : (原始前 9 字节见 g_patches[].expect)
 *                    -> C7 02 00 00 00 00 31 C0 C3   (mov [rdx],0; xor eax,eax; ret)
 *   2) CUtils::IsSingleSessionPerUser
 *        RVA 0x0172C4 : 48 89 5C 24 10 48 89 74 24
 *                    -> C7 01 00 00 00 00 31 C0 C3   (mov [rcx],0; xor eax,eax; ret)
 *
 * 用法:
 *   rdp_multi_patch.exe --install     安装为自动启动服务并立即启动
 *   rdp_multi_patch.exe --uninstall   停止并删除服务
 *   rdp_multi_patch.exe --status      查看 TermService 里当前字节状态
 *   rdp_multi_patch.exe --once        只补一次（控制台模式）
 *   rdp_multi_patch.exe --watch       前台常驻，反复检查并补（Ctrl+C 退出）
 *   rdp_multi_patch.exe               无参数: 由 SCM 启动则作为服务运行
 *
 * 构建 (Linux 交叉编译):
 *   x86_64-w64-mingw32-gcc -O2 -municode -o rdp_multi_patch.exe rdp_multi_patch.c -ladvapi32
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdarg.h>
#include <wchar.h>
#include <string.h>

#define SERVICE_NAME      L"RdpMultiPatch"
#define SERVICE_DISPLAY   L"RDP Multi-Session Memory Patch"
#define TERMSRV_MODULE    L"termsrv.dll"
#define TERMSRV_SERVICE   L"TermService"

#define LOG_DIR           L"C:\\ProgramData\\RdpMultiPatch"
#define LOG_FILE          L"C:\\ProgramData\\RdpMultiPatch\\rdp_multi_patch.log"

#define PATCH_LEN 9

typedef struct {
    const char *name;
    DWORD       rva;
    BYTE        expect[PATCH_LEN];
    BYTE        patch[PATCH_LEN];
} PatchEntry;

static const PatchEntry g_patches[] = {
    {
        "CSessionArbitrationHelper::IsSingleSessionPerUserEnabled",
        0x0000D080,
        { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24 },
        { 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3 }
    },
    {
        "CUtils::IsSingleSessionPerUser",
        0x000172C4,
        { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24 },
        { 0xC7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3 }
    },
};

#define PATCH_COUNT (sizeof(g_patches) / sizeof(g_patches[0]))

typedef enum {
    PR_WAIT = 0,   /* TermService / termsrv.dll 还没就绪，稍后重试 */
    PR_DONE,       /* 已补上或本来就是补丁状态 */
    PR_ERROR       /* 版本或权限不对，不能补 */
} PatchResult;

static SERVICE_STATUS        g_status;
static SERVICE_STATUS_HANDLE g_statusHandle = NULL;
static HANDLE                g_stop = NULL;

/* ------------------------------------------------------------------ */
/* 日志                                                                */
/* ------------------------------------------------------------------ */

static void Log(const char *fmt, ...)
{
    char msg[1024];
    char line[1200];
    SYSTEMTIME st;
    va_list ap;
    HANDLE h;
    DWORD written;

    va_start(ap, fmt);
    _vsnprintf(msg, sizeof(msg) - 1, fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = 0;

    GetLocalTime(&st);
    _snprintf(line, sizeof(line) - 1,
              "%04d-%02d-%02d %02d:%02d:%02d  %s\r\n",
              st.wYear, st.wMonth, st.wDay,
              st.wHour, st.wMinute, st.wSecond, msg);
    line[sizeof(line) - 1] = 0;

    OutputDebugStringA(line);

    CreateDirectoryW(LOG_DIR, NULL);
    h = CreateFileW(LOG_FILE, FILE_APPEND_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, line, (DWORD)strlen(line), &written, NULL);
        CloseHandle(h);
    }
}

/* ------------------------------------------------------------------ */
/* 权限                                                                */
/* ------------------------------------------------------------------ */

static void EnableDebugPrivilege(void)
{
    HANDLE token = NULL;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return;

    if (LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    CloseHandle(token);
}

/* ------------------------------------------------------------------ */
/* 定位 TermService 进程与 termsrv.dll 模块                            */
/* ------------------------------------------------------------------ */

static DWORD FindServicePid(PCWSTR serviceName)
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS_PROCESS ssp;
    DWORD needed = 0;
    DWORD pid = 0;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm)
        return 0;

    svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS);
    if (svc) {
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                 (LPBYTE)&ssp, sizeof(ssp), &needed))
            pid = ssp.dwProcessId;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return pid;
}

static ULONG_PTR FindModuleBase(DWORD pid, PCWSTR moduleName)
{
    HANDLE snap = INVALID_HANDLE_VALUE;
    MODULEENTRY32W me;
    ULONG_PTR base = 0;
    int i;

    for (i = 0; i < 8; i++) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE)
            break;
        if (GetLastError() != ERROR_BAD_LENGTH)
            return 0;
        Sleep(100);
    }
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    ZeroMemory(&me, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, moduleName) == 0) {
                base = (ULONG_PTR)me.modBaseAddr;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

/* ------------------------------------------------------------------ */
/* 写入进程内存                                                        */
/* ------------------------------------------------------------------ */

static BOOL WriteRemote(HANDLE proc, ULONG_PTR addr, const BYTE *data, SIZE_T len)
{
    DWORD oldProtect = 0;
    BOOL ok;

    if (!VirtualProtectEx(proc, (LPVOID)addr, len, PAGE_EXECUTE_READWRITE, &oldProtect))
        return FALSE;

    ok = WriteProcessMemory(proc, (LPVOID)addr, data, len, NULL);
    VirtualProtectEx(proc, (LPVOID)addr, len, oldProtect, &oldProtect);
    if (ok)
        FlushInstructionCache(proc, (LPVOID)addr, len);
    return ok;
}

static BOOL ReadRemote(HANDLE proc, ULONG_PTR addr, BYTE *buf, SIZE_T len)
{
    return ReadProcessMemory(proc, (LPVOID)addr, buf, len, NULL);
}

/* ------------------------------------------------------------------ */
/* 一次完整检查 + 补丁                                                 */
/* ------------------------------------------------------------------ */

static PatchResult EnsurePatched(char *detail, size_t detailLen)
{
    DWORD pid;
    ULONG_PTR base;
    HANDLE proc = NULL;
    size_t i;
    BOOL allDone = TRUE;

    if (detail && detailLen)
        detail[0] = 0;

    pid = FindServicePid(TERMSRV_SERVICE);
    if (pid == 0) {
        if (detail) _snprintf(detail, detailLen - 1, "TermService is not running");
        return PR_WAIT;
    }

    base = FindModuleBase(pid, TERMSRV_MODULE);
    if (base == 0) {
        if (detail) _snprintf(detail, detailLen - 1,
                              "termsrv.dll not loaded yet (pid %lu)", (unsigned long)pid);
        return PR_WAIT;
    }

    proc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                       PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) {
        if (detail) _snprintf(detail, detailLen - 1,
                              "OpenProcess(pid %lu) failed: %lu",
                              (unsigned long)pid, (unsigned long)GetLastError());
        return PR_ERROR;
    }

    for (i = 0; i < PATCH_COUNT; i++) {
        const PatchEntry *p = &g_patches[i];
        ULONG_PTR addr = base + p->rva;
        BYTE cur[PATCH_LEN];

        if (!ReadRemote(proc, addr, cur, PATCH_LEN)) {
            if (detail) _snprintf(detail, detailLen - 1,
                                  "ReadProcessMemory failed at %p: %lu",
                                  (void *)addr, (unsigned long)GetLastError());
            CloseHandle(proc);
            return PR_ERROR;
        }

        if (memcmp(cur, p->patch, PATCH_LEN) == 0) {
            continue;   /* 已经是补丁状态 */
        }

        if (memcmp(cur, p->expect, PATCH_LEN) != 0) {
            if (detail) _snprintf(detail, detailLen - 1,
                                  "unexpected bytes at %p (not build 10.0.17763.3469)",
                                  (void *)addr);
            CloseHandle(proc);
            return PR_ERROR;
        }

        if (!WriteRemote(proc, addr, p->patch, PATCH_LEN)) {
            if (detail) _snprintf(detail, detailLen - 1,
                                  "WriteProcessMemory failed at %p: %lu",
                                  (void *)addr, (unsigned long)GetLastError());
            CloseHandle(proc);
            return PR_ERROR;
        }

        if (!ReadRemote(proc, addr, cur, PATCH_LEN) ||
            memcmp(cur, p->patch, PATCH_LEN) != 0) {
            if (detail) _snprintf(detail, detailLen - 1,
                                  "verify failed at %p", (void *)addr);
            CloseHandle(proc);
            return PR_ERROR;
        }
        allDone = FALSE;   /* 表示这次确实写过 */
    }

    CloseHandle(proc);

    if (detail) {
        if (allDone)
            _snprintf(detail, detailLen - 1,
                      "already patched (pid %lu, termsrv base %p)",
                      (unsigned long)pid, (void *)base);
        else
            _snprintf(detail, detailLen - 1,
                      "patched pid %lu, termsrv base %p",
                      (unsigned long)pid, (void *)base);
    }
    return PR_DONE;
}

/* ------------------------------------------------------------------ */
/* 常驻循环                                                            */
/* ------------------------------------------------------------------ */

static void WatchLoop(void)
{
    char detail[256];
    PatchResult last = (PatchResult)-1;
    int lastPid = -1;

    for (;;) {
        PatchResult r = EnsurePatched(detail, sizeof(detail));
        DWORD pid = FindServicePid(TERMSRV_SERVICE);
        int ipid = (int)pid;

        if (r != last || ipid != lastPid) {
            switch (r) {
            case PR_DONE:  Log("OK: %s", detail); break;
            case PR_WAIT:  Log("WAIT: %s", detail); break;
            default:       Log("ERROR: %s", detail); break;
            }
            last = r;
            lastPid = ipid;
        }

        if (g_stop && WaitForSingleObject(g_stop, 3000) == WAIT_OBJECT_0)
            break;
        if (!g_stop)
            Sleep(3000);
    }
}

/* ------------------------------------------------------------------ */
/* 服务                                                                */
/* ------------------------------------------------------------------ */

static VOID WINAPI ServiceCtrlHandler(DWORD ctrl)
{
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        g_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_statusHandle, &g_status);
        if (g_stop)
            SetEvent(g_stop);
    }
}

static VOID WINAPI ServiceMain(DWORD argc, LPWSTR *argv)
{
    (void)argc; (void)argv;

    g_statusHandle = RegisterServiceCtrlHandlerW(SERVICE_NAME, ServiceCtrlHandler);
    if (!g_statusHandle)
        return;

    ZeroMemory(&g_status, sizeof(g_status));
    g_status.dwServiceType      = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwCurrentState     = SERVICE_RUNNING;
    SetServiceStatus(g_statusHandle, &g_status);

    g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    Log("service started");
    WatchLoop();
    Log("service stopped");

    if (g_stop) {
        CloseHandle(g_stop);
        g_stop = NULL;
    }
    g_status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_statusHandle, &g_status);
}

/* ------------------------------------------------------------------ */
/* 安装 / 卸载 / 状态                                                  */
/* ------------------------------------------------------------------ */

static int InstallService(void)
{
    wchar_t path[MAX_PATH];
    SC_HANDLE scm, svc;
    SC_ACTION actions[3];
    SERVICE_FAILURE_ACTIONSW fa;

    if (!GetModuleFileNameW(NULL, path, MAX_PATH)) {
        printf("GetModuleFileName failed: %lu\n", (unsigned long)GetLastError());
        return 1;
    }

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        printf("OpenSCManager failed: %lu (run as administrator)\n",
               (unsigned long)GetLastError());
        return 1;
    }

    svc = CreateServiceW(scm, SERVICE_NAME, SERVICE_DISPLAY,
                         SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                         SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                         path, NULL, NULL, NULL, NULL, NULL);
    if (!svc) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS);
            if (svc)
                ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                     SERVICE_NO_CHANGE, path, NULL, NULL, NULL,
                                     NULL, NULL, SERVICE_DISPLAY);
        }
        if (!svc) {
            printf("CreateService/OpenService failed: %lu\n", (unsigned long)err);
            CloseServiceHandle(scm);
            return 1;
        }
    }

    ZeroMemory(actions, sizeof(actions));
    actions[0].Type = SC_ACTION_RESTART; actions[0].Delay = 5000;
    actions[1].Type = SC_ACTION_RESTART; actions[1].Delay = 15000;
    actions[2].Type = SC_ACTION_RESTART; actions[2].Delay = 60000;
    ZeroMemory(&fa, sizeof(fa));
    fa.dwResetPeriod = 86400;
    fa.cActions = 3;
    fa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);

    if (!StartServiceW(svc, 0, NULL)) {
        DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING)
            printf("StartService failed: %lu (will still start at boot)\n",
                   (unsigned long)err);
    } else {
        printf("service started\n");
    }

    printf("installed: %ls\n  binPath = %ls\n", SERVICE_NAME, path);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

static int UninstallService(void)
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS ss;

    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) {
        printf("OpenSCManager failed: %lu\n", (unsigned long)GetLastError());
        return 1;
    }
    svc = OpenServiceW(scm, SERVICE_NAME, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        printf("OpenService failed: %lu\n", (unsigned long)GetLastError());
        CloseServiceHandle(scm);
        return 1;
    }
    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    if (!DeleteService(svc))
        printf("DeleteService failed: %lu\n", (unsigned long)GetLastError());
    else
        printf("service removed\n");
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}

static void PrintHex(const BYTE *b, int n)
{
    int i;
    for (i = 0; i < n; i++)
        printf("%02X ", b[i]);
}

static int ShowStatus(void)
{
    DWORD pid = FindServicePid(TERMSRV_SERVICE);
    ULONG_PTR base;
    HANDLE proc;
    size_t i;

    printf("TermService pid: %lu\n", (unsigned long)pid);
    if (!pid) {
        printf("TermService is not running\n");
        return 1;
    }
    base = FindModuleBase(pid, TERMSRV_MODULE);
    printf("termsrv.dll base: %p\n", (void *)base);
    if (!base) {
        printf("termsrv.dll not loaded\n");
        return 1;
    }

    EnableDebugPrivilege();
    proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) {
        printf("OpenProcess failed: %lu\n", (unsigned long)GetLastError());
        return 1;
    }

    for (i = 0; i < PATCH_COUNT; i++) {
        const PatchEntry *p = &g_patches[i];
        BYTE cur[PATCH_LEN];
        const char *state = "UNKNOWN";
        if (!ReadRemote(proc, base + p->rva, cur, PATCH_LEN)) {
            printf("%-58s read failed (%lu)\n", p->name,
                   (unsigned long)GetLastError());
            continue;
        }
        if (memcmp(cur, p->patch, PATCH_LEN) == 0) state = "PATCHED";
        else if (memcmp(cur, p->expect, PATCH_LEN) == 0) state = "ORIGINAL";
        printf("%-58s %-8s ", p->name, state);
        PrintHex(cur, PATCH_LEN);
        printf("\n");
    }
    CloseHandle(proc);
    return 0;
}

/* ------------------------------------------------------------------ */
/* 入口                                                                */
/* ------------------------------------------------------------------ */

static BOOL WINAPI ConsoleCtrl(DWORD type)
{
    (void)type;
    if (g_stop)
        SetEvent(g_stop);
    return TRUE;
}

static void Usage(void)
{
    printf("rdp_multi_patch (termsrv 10.0.17763.3469, x64)\n"
           "  --install     install + start service (auto start at boot)\n"
           "  --uninstall   stop + delete service\n"
           "  --status      show current bytes inside TermService\n"
           "  --once        patch once\n"
           "  --watch       run in foreground and keep checking\n");
}

int wmain(int argc, wchar_t **argv)
{
    if (argc < 2) {
        SERVICE_TABLE_ENTRYW table[] = {
            { (LPWSTR)SERVICE_NAME, (LPSERVICE_MAIN_FUNCTIONW)ServiceMain },
            { NULL, NULL }
        };
        if (!StartServiceCtrlDispatcherW(table)) {
            if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
                EnableDebugPrivilege();
                SetConsoleCtrlHandler(ConsoleCtrl, TRUE);
                g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
                WatchLoop();
                return 0;
            }
            return (int)GetLastError();
        }
        return 0;
    }

    if (_wcsicmp(argv[1], L"--install") == 0)
        return InstallService();
    if (_wcsicmp(argv[1], L"--uninstall") == 0)
        return UninstallService();
    if (_wcsicmp(argv[1], L"--status") == 0)
        return ShowStatus();
    if (_wcsicmp(argv[1], L"--once") == 0) {
        char detail[256];
        PatchResult r;
        EnableDebugPrivilege();
        r = EnsurePatched(detail, sizeof(detail));
        printf("%s: %s\n", r == PR_DONE ? "OK" : (r == PR_WAIT ? "WAIT" : "ERROR"), detail);
        return r == PR_DONE ? 0 : (r == PR_WAIT ? 2 : 1);
    }
    if (_wcsicmp(argv[1], L"--watch") == 0) {
        EnableDebugPrivilege();
        SetConsoleCtrlHandler(ConsoleCtrl, TRUE);
        g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
        WatchLoop();
        return 0;
    }

    Usage();
    return 1;
}