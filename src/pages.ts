// Server-rendered HTML: OAuth consent / error pages and service landing page.
import { escapeHtml as e } from "./http.js";

const PAGE_STYLE = `
:root{color-scheme:dark;font-family:system-ui,-apple-system,sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e8eefc;padding:24px}
.card{max-width:460px;width:100%;background:#121a33;border:1px solid #243056;border-radius:16px;padding:28px;box-sizing:border-box}
h1{margin:0 0 8px;font-size:1.25rem}
p{color:#a9b6d6;line-height:1.5;font-size:.95rem}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;margin:16px 0;font-size:.9rem}
dt{color:#7a89ad}dd{margin:0;word-break:break-all;color:#e8eefc}
label{display:block;margin:16px 0 6px;font-size:.85rem;color:#c5d0ea}
label.check{display:flex;gap:8px;align-items:center}
input[type=password]{width:100%;box-sizing:border-box;padding:12px 14px;border-radius:10px;border:1px solid #243056;background:#0b1226;color:#e8eefc}
button{margin-top:18px;width:100%;padding:12px;border:0;border-radius:10px;background:#3b82f6;color:#fff;font-weight:600;cursor:pointer}
.err{color:#fca5a5;margin-top:12px}
.meta{font-size:.8rem;color:#7a89ad;margin-top:16px}`;

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${e(title)}</title><style>${PAGE_STYLE}</style>
</head><body><main class="card">${body}</main></body></html>`;
}

export function errorPage(message: string): string {
  return page("Authorization error", `<h1>无法授权 / Authorization error</h1><p class="err">${e(message)}</p>`);
}

export interface ConsentPageParams {
  action: string;
  csrfToken: string;
  clientName: string;
  redirectUri: string;
  allowWrite: boolean;
  writeRequested: boolean;
  error?: string;
}

/** Consent + password form with a single-use bound CSRF nonce hidden field. */
export function consentPage({
  action,
  csrfToken,
  clientName,
  redirectUri,
  allowWrite,
  writeRequested,
  error = "",
}: ConsentPageParams): string {
  const target = new URL(redirectUri);
  const writeBox = allowWrite
    ? `<label class="check"><input type="checkbox" name="write" value="1"${writeRequested ? " checked" : ""}/> 允许写操作（域名管理、单条/批量增删改解析记录）</label>`
    : `<p class="meta">服务端处于只读模式（READ_ONLY），仅授予查询权限。</p>`;
  return page(
    "Authorize DNSPod MCP",
    `<h1>授权 DNSPod MCP</h1>
<p>确认客户端名称和回调地址无误后再输入管理员密码：</p>
<dl><dt>客户端</dt><dd>${e(clientName)}</dd><dt>回调地址</dt><dd>${e(target.origin + target.pathname)}</dd></dl>
<form method="post" action="${e(action)}">
  <input type="hidden" name="csrf_token" value="${e(csrfToken)}"/>
  <label for="pw">管理密码 / Password</label>
  <input id="pw" name="password" type="password" required autofocus autocomplete="current-password"/>
  ${writeBox}
  <button type="submit">授权 / Authorize</button>
</form>
${error ? `<p class="err">${e(error)}</p>` : ""}
<p class="meta">授权码只会发送到上面的回调地址。腾讯云 API 密钥始终保留在服务端。</p>`
  );
}

export interface HomePageToolSummary {
  name: string;
  scope: "mcp:read" | "mcp:write";
  description: string;
  destructive?: boolean;
}

export function homePage(
  issuer: string,
  serverInfo: { name: string; version: string },
  tools: HomePageToolSummary[]
): string {
  const rows = tools
    .map((t) => {
      const badge = t.destructive
        ? `<span class="tag warn">write · guarded</span>`
        : t.scope === "mcp:write"
          ? `<span class="tag write">write</span>`
          : `<span class="tag read">read</span>`;
      return `<li><code>${e(t.name)}</code> ${badge}<span>${e(t.description)}</span></li>`;
    })
    .join("");

  return `<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${e(serverInfo.name)}</title>
<style>
:root{color-scheme:dark;font-family:system-ui,-apple-system,sans-serif}
body{margin:0;background:#0b1020;color:#e8eefc;padding:32px 20px}
main{max-width:760px;margin:0 auto;background:#121a33;border:1px solid #243056;border-radius:16px;padding:28px}
h1{margin:0 0 8px;font-size:1.5rem}
h2{margin:24px 0 10px;font-size:1.05rem;color:#c5d0ea}
p{color:#a9b6d6;line-height:1.6}
code{background:#0b1226;border:1px solid #243056;border-radius:6px;padding:2px 6px;font-family:ui-monospace,SFMono-Regular,monospace;font-size:.88em}
.endpoint{display:block;padding:12px 14px;margin:12px 0;font-size:.95rem;overflow-x:auto}
ul{list-style:none;padding:0;margin:0;display:grid;gap:8px}
li{display:grid;grid-template-columns:minmax(185px,auto) auto 1fr;gap:8px 10px;align-items:baseline;padding:8px 10px;background:#0d142a;border:1px solid #1e294b;border-radius:10px;font-size:.88rem}
li span:last-child{color:#a9b6d6}
.tag{font-size:.72rem;padding:2px 7px;border-radius:999px;font-weight:600;white-space:nowrap}
.tag.read{background:#123026;color:#6ee7b7}
.tag.write{background:#1e2b52;color:#93c5fd}
.tag.warn{background:#451a1a;color:#fca5a5}
</style>
</head><body><main>
<h1>${e(serverInfo.name)} <small style="color:#7a89ad;font-weight:400">v${e(serverInfo.version)}</small></h1>
<p>腾讯云 DNSPod 远程 MCP 服务（OAuth 2.1 + PKCE S256 + Streamable HTTP）。</p>
<h2>MCP 端点</h2>
<code class="endpoint">${e(issuer)}/mcp</code>
<h2>已注册工具（${tools.length}）</h2>
<ul>${rows}</ul>
</main></body></html>`;
}
