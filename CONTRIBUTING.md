# 参与 HostLens

请在个人测试目录工作。用临时文本、内存数据库或脱敏的合成记录复现问题，不提交个人设备数据。

## 开发与自测

1. 在隔离环境安装 `requirements.txt`。Python 3.10+ 用于服务与测试，Node.js 18+ 用于前端逻辑测试。
2. 修改 `hostlens/ui/` 或预设样本后执行 `python build_demo.py`，不要手工修改生成的 HTML。修改健康演示或版本号后执行 `python scripts/cover.py`。
3. 运行 `python -m unittest discover -s tests`、`node --test tests/ui.test.cjs`。界面改动还应按 [浏览器说明](docs/VALIDATION.md) 进行交互检查。
4. 新增或移除公开文件时同步更新 `release-files.txt`，按 Unicode 文件名排序。仅暂存逐项检查过的路径。执行 `python scripts/verify_repo.py` 并查看 `git diff --cached`。该检查使用明确的公开清单，不是完整的密钥扫描服务。
5. 在 PR 中写明动机、变化、复现步骤、通过的实际环境和未验证条件。

## 设计约定

- 规则保持纯函数。提供正常样本、命中边界、缺失输入与合适的误报解释。上轮受限时不可用本轮结果猜测前次完整性。
- 采集代码不接收可执行命令。浏览器提交的路径只用于匹配已观测对象。新增报告字段默认最小化。
- 变更 SQLite 结构时保留旧数据，加入回读和失败回滚测试。并发复核须校验版本。
- 不提交会话链接、`config.json`、`watch/`、`.hostlens/` 或真实导出。安全问题见 [SECURITY.md](SECURITY.md)。

提交贡献即表示同意将有权提交的改动按本仓库 [MIT 许可证](LICENSE) 提供。
