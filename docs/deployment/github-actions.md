# GitHub Actions 部署

## 安全说明

`NS_COOKIE` 是登录凭证，只能保存在 **Actions Secrets** 中，不能保存在 Actions Variables 中。Variables 是明文配置，不适合存放 Cookie、密码或 Token。

如果旧版本曾经把 `NS_COOKIE` 写进 Variables，请立即：

1. 在 NodeSeek 重新登录，使旧 Cookie 失效；
2. 删除仓库中的 `NS_COOKIE` Variable；
3. 把新 Cookie 添加为同名 Secret；
4. 如果旧 PAT 权限过大，撤销它并按下面方式重新创建。

## 可选：自动把新 Cookie 写回 Secret

脚本可以在重新登录后，使用 GitHub 官方 sealed-box 加密方式把新 Cookie 写回 `NS_COOKIE` Secret。这个功能需要一个 PAT；不配置 `GH_PAT` 时不会自动回写，但签到本身仍可运行。

请创建 **fine-grained personal access token**：

1. 打开 GitHub 的 Developer settings → Personal access tokens → Fine-grained tokens；
2. Repository access 只选择本仓库；
3. 只授予更新 Actions Secrets 所需的 Secrets 读写权限；
4. 设置合理的过期时间；
5. 不要授予完整的 `repo`、`workflow` 或 Contents 写权限。

然后把 Token 保存为仓库 Secret：

- 名称：`GH_PAT`
- 值：刚创建的 fine-grained PAT

## 添加仓库 Secrets

进入仓库的 **Settings → Secrets and variables → Actions → Secrets**，添加需要的配置：

| Secret 名称 | 必要性 | 说明 |
| --- | --- | --- |
| `NS_COOKIE` | 建议 | NodeSeek Cookie，多账号用 `&` 或换行分隔。必须放在 Secrets，不能放在 Variables |
| `USER` / `PASS` | 可选 | 未编号账号；Cookie 明确失效时用于重新登录 |
| `USER1` / `PASS1` … `USER5` / `PASS5` | 可选 | 编号账号，与 Cookie 列表按顺序对应 |
| `SOLVER_TYPE` | 条件必填 | `turnstile` 或 `yescaptcha` |
| `API_BASE_URL` | 条件必填 | 自建验证码服务或 YesCaptcha API 地址 |
| `CLIENTT_KEY` | 条件必填 | 验证码服务密钥；也兼容 `CLIENT_KEY` |
| `GH_PAT` | 可选 | 仅用于把新 Cookie 加密写回 `NS_COOKIE` Secret |
| `TG_BOT_TOKEN` | 可选 | Telegram Bot Token |
| `TG_USER_ID` | 可选 | Telegram 用户或群组 ID |
| `TG_THREAD_ID` | 可选 | Telegram 超级群组话题 ID |

> 只有明确判断 Cookie 失效时，脚本才会使用账号密码重新登录。403、网络错误、限流和服务端错误不会触发验证码登录。

> 普通 push 不会触发真实签到。签到只由定时任务或手动运行 Workflow 触发；任一账号失败时，Workflow 会显示为失败。
