# `eval-template-app` — OPL Eval 轨道 B（异构定制容器）项目模板

本仓库为 OPL Eval **轨道 B（定制容器轨）** 的最小开箱即用项目模板，完整实现 **L0 运行时契约** 与 **L2 结果归档格式（`opl_eval_export.v1`）**，常驻内存 `< 25 MiB`。

## L0 必选运行时契约检查表

1. 监听环境变量 `PORT`（默认 `8080`），前端静态资源、后端 API、`303` 跳转全部挂载在 `EVAL_BASE_PATH=/<slug>` 下（Caddy 完整透传子路径，不剥离前缀）。
2. 免鉴权 `GET /<slug>/healthz` 返回 HTTP `200`。
3. 持久化文件与 SQLite WAL 数据库统一写入 `/data`（宿主机挂载 `/srv/opl-eval/data/apps/<slug>:/data`，固定 `1000:1000` + `0750` 最小权限），兼容 `--read-only` 根文件系统与非 `root`（`USER 1000:1000`）运行。
4. 会话 Cookie 严格命名为 `eval_<slug>_sid`，同时带 `Path=/<slug>; HttpOnly; Secure; SameSite=Lax`；`localStorage` 键名带 `eval:<slug>:` 前缀。
5. Magic Link `?t=<token>` 登录后立即 `303 See Other` 清洗地址栏并输出 `Referrer-Policy: no-referrer`。
6. 大尺寸医学影像与视频必须走对象存储（如 COS/S3）预签名直出 URL，严禁经评测网关宿主机反向代理大媒体流量。

## 免 SSH 自助发布与运维

1. **准入与配置**：向课题组私有管理主仓 `<org>/opl-ops-expert-eval` 提交 `projects/registry.json` 准入 PR 后，在本仓库 `Settings -> Secrets and variables -> Actions` 配置：
   - **Repository Variable** `EVAL_ORIGIN`：评测平台根地址（例如 `https://eval.example.org`）；若仓库名非 `eval-<slug>` 可附加 `EVAL_SLUG=<slug>`。
   - **Repository Secret** `EVAL_DEPLOY_TOKEN`：管理员下发的本项目专属部署密钥。
2. **自动构建与按 Digest 滚动发布（`.github/workflows/deploy.yml`）**：推送 `main` 后在 GitHub Actions 构建镜像推送至 GHCR（宿主机零 `docker build`），并携带 `EVAL_DEPLOY_TOKEN` 的 HMAC-SHA256 签名调用 `POST /_ops/apps/<slug>/deploy`；若 `/healthz` 在 `30s` 内未就绪，基座自动回滚至上一健康镜像 digest。
3. **自助查日志与重启（`.github/workflows/ops.yml`）**：在 GitHub Actions 页面手动触发 `Self-Service Logs & Restart`，免 SSH 查看最新 120 行脱敏日志或重启本项目容器。
