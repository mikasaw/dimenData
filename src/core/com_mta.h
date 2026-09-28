// ============================================================
// COM MTA 初始化（线程退出自动配对撤销）
// CoInitializeEx 仅在返回 S_OK 时真正加了一次引用——此时登记线程本地
// 守卫，线程退出时 CoUninitialize 撤销；S_FALSE=本线程已被他人初始化、
// RPC_E_CHANGED_MODE=他人持有别的模式，都不归我们撤销。
// 未配对的后果：hwfp.dll 每次采集泄漏 workers 个 MTA 引用，且宿主调用
// 线程被永久改为 MTA（后续同线程 CoInitialize(nullptr) 得 RPC_E_CHANGED_MODE）。
// ============================================================
#pragma once
#include <windows.h>
#include <objbase.h>

namespace com {

// 返回 CoInitializeEx 的 HRESULT：
//   S_OK          本次真正加了引用（已登记线程退出守卫）
//   S_FALSE       本线程已被他人以 MTA 初始化（可用，不撤销）
//   RPC_E_CHANGED_MODE 等   调用方自行决定是否继续
inline HRESULT InitMtaScoped() {
    const HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (hr == S_OK) {
        struct Guard { ~Guard() { CoUninitialize(); } };
        thread_local Guard g;   // 本线程首次 S_OK 时登记，线程退出时撤销
    }
    return hr;
}

} // namespace com
