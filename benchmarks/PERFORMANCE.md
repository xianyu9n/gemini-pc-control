# 本机合成性能回归（#12）

在仓库根目录、项目 Python 3.11 环境中运行。不要指向在线服务。测试会创建临时工作区、合成账户和仅监听 127.0.0.1 的临时 worker；不打开项目的 .env、真实审计记录、真实屏幕或隧道。可选的 shell 探针仅在 Windows 标准安装位置执行固定的 echo，缺少的项目单独列为 skipped。

~~~powershell
python -m pytest -q tests/test_benchmarks_performance.py tests/test_hot_reload_events.py
python -m benchmarks.run --suite all --fail-on-redline --output short.json --markdown short.md
python -m benchmarks.run --suite gateway --samples 5 --reloads 3 --save-baseline gateway.json
python -m benchmarks.run --suite gateway --samples 5 --reloads 3 --compare gateway.json --fail-on-regression
~~~

all 包含原 security、agent 和 tools、codemode、gateway、auth，不含 soak。普通测试仅执行 8 次混合调用的小型长稳自检。下列重负载仅在手动指定时执行，可能占用较多本机 CPU、磁盘和时间：

~~~powershell
python -m benchmarks.run --suite tools --files 5000 --transfer-mib 50 --output-lines 50000 --samples 2 --fail-on-redline
python -m benchmarks.run --suite soak --operations 5000 --reloads 3 --output soak.json --fail-on-redline
~~~

- **tools**：遍历和搜索遵守工具的上限；检查 JSON 中的实际扫描量及截断标志。写放大为内容与快照的逻辑字节比，不是硬盘写入计数。分片校验统计哈希读量与有效字节比，峰值用 tracemalloc，不是 RSS。网络使用 MockTransport，图像和进程表为合成数据。搜索到期使用模拟时钟，未测对抗性正则实际耗时。进程树停止探针限 Windows。
- **codemode**：两个只读入口执行相同多文件统计，校验结果，并用有界慢读测超时回收。轮次为逻辑工具调用数，Token 为请求参数与返回值的离线估计。语法负例拒绝率不代表沙箱逃逸拦截率；未新增逃逸、内存耗尽或攻击载荷。
- **gateway**：对比直连和代理（预热后），分开记录请求头门禁、摘要、审计和含相关工作的 ToolGuard。有限 MCP 响应正常 EOF 不算断流；管理端 /api/events 必须在同一客户端连接上收到切换前的事件和旧 worker 排空后指定文件的成功审计，之后才主动关闭。server_eof、http_error、timeout 或丢失标记事件均失败。上游仅在明确换代后按原订阅和凭据重新鉴权；事件源无持久 ID 或回放，不能推导切换瞬间逐条无损。未测外网或持续多分钟的请求。
- **auth**：只测试本地状态机与合成会话，含并发刷新、窗口过期和次数上限时的家族吊销、限流桶容量及动态注册落盘。待审批票据仅在内存中，不计文件大小。
- **soak**：混合只读 MCP 调用和多次换代，独立验证临时工作区原子写入与审计轮转。RSS 与句柄取父进程和当代 worker 之和。每千次调用的斜率仅供分析，不作为短样本泄漏结论。

报告保留套件、工作量和平台。请在同一设备、相同参数及相近负载下比较；少量样本只能用于冒烟。--fail-on-redline 不因延迟抖动失败；--fail-on-regression 必须搭配 --compare，另按 METRIC_SPECS 的方向和绝对容差判定变化。已损坏的基准不能豁免本轮硬红线。原 baseline.json 可继续使用，未记录的新增指标标为 NEW，请另存自己的基线。
