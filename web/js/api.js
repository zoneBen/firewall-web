/* API 封装：统一附带 CSRF 校验头，解包 { success, data, error } 响应信封。
   所有地址均相对于当前页面所在目录解析，因此同时支持根路径部署与
   Nginx 子路径反向代理（例如 https://example.com/firewall/）。 */
(function () {
  const FW = (window.FW = window.FW || {});

  // 应用根地址（始终以 / 结尾）：
  //   根路径部署        → https://host:8443/
  //   子路径 /firewall/ → https://host/firewall/
  const BASE = (function () {
    try {
      return new URL('./', document.baseURI).href;
    } catch (e) {
      return location.href.replace(/[?#].*$/, '').replace(/[^/]*$/, '');
    }
  })();

  class ApiError extends Error {
    constructor(message, status) {
      super(message);
      this.name = 'ApiError';
      this.status = status || 0;
    }
  }

  async function request(method, url, body) {
    const opts = {
      method,
      credentials: 'same-origin',
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        'Accept': 'application/json',
      },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    // 调用方统一以 /api/... 书写，这里去掉开头的 / 后拼接到当前应用根地址，避免写死站点根路径
    const rel = String(url).replace(/^\/+/, '');
    let res;
    try {
      res = await fetch(BASE + rel, opts);
    } catch (e) {
      throw new ApiError('网络错误：无法连接到服务器', 0);
    }
    let payload = null;
    try {
      payload = await res.json();
    } catch (e) {
      /* 非 JSON 响应 */
    }
    if (!res.ok || !payload || payload.success === false) {
      const msg = (payload && payload.error) || `请求失败（HTTP ${res.status}）`;
      if (res.status === 401 && typeof FW.onUnauthorized === 'function') {
        FW.onUnauthorized();
      }
      throw new ApiError(msg, res.status);
    }
    return payload.data;
  }

  FW.api = {
    ApiError,
    baseUrl: () => BASE,
    // 将 'api/...' 解析为基于当前应用根地址的完整地址（供下载等非 JSON 信封请求使用）
    resolve: (path) => BASE + String(path).replace(/^\/+/, ''),
    get: (url) => request('GET', url),
    post: (url, body) => request('POST', url, body === undefined ? {} : body),
    put: (url, body) => request('PUT', url, body === undefined ? {} : body),
    del: (url) => request('DELETE', url),
  };
})();
