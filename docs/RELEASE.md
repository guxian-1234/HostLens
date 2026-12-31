# 构建与演示部署

## 本地构建

建议在干净的仓库副本和虚拟环境中操作。使用已安装的 Python 3.10+ 和 Node.js 18+。

```bash
python -m pip install -r requirements.txt "setuptools>=77" wheel
python scripts/verify_repo.py
python -m unittest discover -s tests
node --test tests/ui.test.cjs
python scripts/release.py
python scripts/check_artifacts.py dist
```

`release.py` 只复制 `release-files.txt` 中列出的常规文件，在独立临时目录生成源码 ZIP、纯 Python wheel、演示 HTML 和 `SHA256SUMS.txt`。已有 `dist` 非空时需先移走旧产物。脚本不会创建标签、推送仓库或上传文件。校验值用来核对字节一致性，未提供发布者数字签名。应从可信渠道取得清单。

验证项目安装时，在新虚拟环境中执行 `python -m pip install .`，再运行 `python scripts/smoke_install.py`。若要验证构建产物，请将安装命令中的点换成 `dist` 中实际生成的 wheel 路径。

## 工作流

| 名称 | 触发 | 输出 |
| --- | --- | --- |
| Test | 推送、拉取请求或手动 | 两种 Python 版本和两个操作系统的测试、安装检查。另一个任务对合成页面运行 Chromium，保存界面截图 |
| Build release artifacts | 手动 | 先调用 Test，再构建与检查。默认只保存产物。仅默认分支勾选 `publish` 时创建 Release |
| Publish synthetic demo | 手动，仅默认分支 | 重新生成预设演示，只发布单个 `index.html` |

## 从指定提交发布

在 Actions 的 Build release artifacts 选择默认分支。保留 `publish` 关闭可以预演构建，下载的完整附件应在相同提交中执行 `python scripts/check_artifacts.py 附件目录`。该目录必须只含四个发布文件。检查命令会核对版本、文件清单与校验值，并对照当前工作树检查源码、演示、wheel 内的程序文件与控制台命令。校验前应确认工作树来自可信来源。

准备公开版本时，确认该提交对应的版本记录和测试结果。勾选 `publish` 后，工作流会重新测试并从同一次运行取回附件，检查版本与现有标签。只在发布任务中授予仓库内容写入权限。命令会以本次运行的提交为目标创建版本并上传四个附件，不会强制移动已存在的标签或覆盖已存在的 Release。托管静态演示使用单独的工作流。

## 发布前核对

- 复核 `git ls-files` 和差异，确保没有运行时配置、真实主机数据、会话链接和个人导出。
- 从干净副本运行测试。记录实际平台和失败项。只有看到对应任务通过后才标记其状态。
- 手动验收 Windows 启动、设置窗口、权限提示、旧数据回读与脱敏导出。
- 若要托管演示，在仓库 Settings → Pages 中选择 GitHub Actions 作为构建来源，再从 Actions 手动运行 Publish synthetic demo。确认浏览器显示“演示模式”。不要把本地监控服务部署到网页托管环境。
- 发布版本时核对 `hostlens/__init__.py`、[版本记录](../CHANGELOG.md)、演示页、封面及验证范围。可在 GitHub Releases 中使用对应版本标签上传经核对的四个文件。

[GitHub Pages 工作流说明](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages) · [GitHub 发布管理](https://docs.github.com/en/repositories/releasing-projects-on-github/managing-releases-in-a-repository)
