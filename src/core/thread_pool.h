// ============================================================
// 极简线程池（零依赖）：固定工作线程 + 任务队列 + 等待空闲
// worker_init 在每个工作线程启动时执行一次（如 COM 的 CoInitializeEx）
// 任务异常防线：worker 捕获一切异常（防 std::terminate 带崩宿主进程，
// hwfp.dll 场景尤为关键），HadTaskException() 供上层诊断
// ============================================================
#pragma once
#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

class ThreadPool {
public:
    ThreadPool(size_t workers, std::function<void()> worker_init = nullptr) {
        for (size_t i = 0; i < workers; ++i)
            threads_.emplace_back([this, worker_init] {
                if (worker_init) {
                    try { worker_init(); } catch (...) { had_exception_ = true; }
                }
                for (;;) {
                    std::function<void()> task;
                    {
                        std::unique_lock<std::mutex> lk(mu_);
                        cv_.wait(lk, [&] { return stop_ || !tasks_.empty(); });
                        if (stop_ && tasks_.empty()) return;
                        task = std::move(tasks_.front());
                        tasks_.pop();
                    }
                    try {
                        task();
                    } catch (...) {
                        // 异常逃出线程函数即 std::terminate（整个进程/宿主硬崩），
                        // 且 busy_ 永不回零会卡死 WaitIdle——这里兜底吞掉并记录
                        had_exception_ = true;
                    }
                    {
                        std::lock_guard<std::mutex> lk(mu_);
                        if (--busy_ == 0 && tasks_.empty()) done_cv_.notify_all();
                    }
                }
            });
    }

    ~ThreadPool() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : threads_) t.join();
    }

    void Post(std::function<void()> task) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            ++busy_;
            tasks_.push(std::move(task));
        }
        cv_.notify_one();
    }

    // 等待全部已入队任务完成（阻塞）
    void WaitIdle() {
        std::unique_lock<std::mutex> lk(mu_);
        done_cv_.wait(lk, [&] { return tasks_.empty() && busy_ == 0; });
    }

    // 是否有任务/初始化抛过异常（诊断用；吞掉的异常不再传播）
    bool HadTaskException() const { return had_exception_.load(); }

private:
    std::vector<std::thread> threads_;
    std::queue<std::function<void()>> tasks_;
    std::mutex mu_;
    std::condition_variable cv_, done_cv_;
    bool stop_ = false;
    int  busy_ = 0;
    std::atomic<bool> had_exception_{ false };
};
