/* API 封装：统一附带 CSRF 校验头，解包 { success, data, error } 响应信封 */
(function () {
  const FW = (window.FW = window.FW || {});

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
    let res;
    try {
      res = await fetch(url, opts);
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
    get: (url) => request('GET', url),
    post: (url, body) => request('POST', url, body === undefined ? {} : body),
    put: (url, body) => request('PUT', url, body === undefined ? {} : body),
    del: (url) => request('DELETE', url),
  };
})();
