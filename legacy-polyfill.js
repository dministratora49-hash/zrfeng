/* ============================================================================
   legacy-polyfill.js —— 给 IE / 老 WebView 补齐站点依赖的 ES 特性
   ----------------------------------------------------------------------------
   站点前端刻意写成 ES5 风格（没有箭头函数、没有 const/let），
   所以语法层面 IE 能解析。真正缺的是「运行时 API」：

     Promise         IE 全系没有          → 整个 fetch 链都没法用
     fetch           IE 全系没有          → 所有接口调用失效
     Object.assign   IE 没有              → 部分合并逻辑报错
     Array.from      IE 没有              → 数组转换报错
     String.includes / startsWith / endsWith
     URLSearchParams IE 没有              → 登录页取 ?next= 报错

   本文件只管「补 API」，不改任何业务逻辑。
   加载方式：只在 IE 下经条件注释加载（见各页面 <head>），
   而且排在业务脚本之前，所以业务代码不需要知道 polyfill 的存在。

   实现都很朴素，只为「够用」——不是通用 polyfill 库，
   不做 IE8 及更早版本的兼容（那些连 addEventListener 都没有）。
   ============================================================================ */
(function () {
  'use strict';

  // 只在真的缺东西时才干活，现代浏览器连这个分支都不进
  var needAny = (typeof Promise === 'undefined')
    || (typeof window.fetch !== 'function')
    || (typeof Object.assign !== 'function')
    || (typeof Array.from !== 'function');
  if (!needAny) return;

  /* ---------------------------------------------------------------- Promise
   * 最小可用实现：支持 then / catch / resolve / reject / all。
   * 不支持 finally（代码里没用到）。
   */
  if (typeof Promise === 'undefined') {
    var PENDING = 0, FULFILLED = 1, REJECTED = 2;

    function asap(fn) {
      // IE 里 setTimeout 最小 4ms，但这里只是把回调挪到当前栈之后，够用
      setTimeout(fn, 0);
    }

    function Internal(executor) {
      var self = this;
      self._state = PENDING;
      self._value = undefined;
      self._handlers = [];

      function settle(state, value) {
        if (self._state !== PENDING) return;
        // 跟原生一样：resolve 一个 thenable 时要继续等它
        if (state === FULFILLED && value && typeof value.then === 'function') {
          try {
            value.then(function (v) { settle(FULFILLED, v); },
                       function (r) { settle(REJECTED, r); });
          } catch (e) {
            settle(REJECTED, e);
          }
          return;
        }
        self._state = state;
        self._value = value;
        self._flush();
      }

      self._flush = function () {
        if (self._state === PENDING) return;
        asap(function () {
          var hs = self._handlers;
          self._handlers = [];
          for (var i = 0; i < hs.length; i++) {
            try { hs[i](); } catch (e) { /* 回调异常不能影响其它回调 */ }
          }
        });
      };

      self._subscribe = function (onOk, onFail) {
        var self2 = self;
        self._handlers.push(function () {
          var cb = self2._state === FULFILLED ? onOk : onFail;
          if (typeof cb !== 'function') return;
          try {
            var r = cb(self2._value);
            if (r && typeof r.then === 'function') {
              r.then(function (v) { self2._child && self2._child._resolve(v); },
                     function (e) { self2._child && self2._child._reject(e); });
            } else if (self2._child) {
              self2._child._resolve(r);
            }
          } catch (e) {
            if (self2._child) self2._child._reject(e);
          }
        });
        self._flush();
      };

      self._child = null;
      self._resolve = function (v) { settle(FULFILLED, v); };
      self._reject = function (r) { settle(REJECTED, r); };

      try {
        executor(self._resolve, self._reject);
      } catch (e) {
        self._reject(e);
      }
    }

    Internal.prototype.then = function (onOk, onFail) {
      var child = new Internal(function () {});
      this._child = child;
      this._subscribe(onOk, onFail);
      return child;
    };

    Internal.prototype['catch'] = function (onFail) {
      return this.then(null, onFail);
    };

    function PromiseShim(executor) {
      return new Internal(executor);
    }

    PromiseShim.resolve = function (v) {
      if (v && typeof v.then === 'function') return v;
      return new Internal(function (res) { res(v); });
    };

    PromiseShim.reject = function (r) {
      return new Internal(function (_, rej) { rej(r); });
    };

    PromiseShim.all = function (list) {
      var arr = [];
      for (var i = 0; i < list.length; i++) arr.push(list[i]);
      return new Internal(function (res, rej) {
        if (!arr.length) return res([]);
        var out = new Array(arr.length);
        var left = arr.length;
        for (var j = 0; j < arr.length; j++) {
          (function (idx) {
            PromiseShim.resolve(arr[idx]).then(function (v) {
              out[idx] = v;
              if (--left === 0) res(out);
            }, rej);
          })(j);
        }
      });
    };

    window.Promise = PromiseShim;
    if (typeof globalThis !== 'undefined') globalThis.Promise = PromiseShim;
  }

  /* ------------------------------------------------------------------ fetch
   * 用 XMLHttpRequest 实现，签名对齐标准 fetch(url, {method, headers, body})。
   * 返回 Promise<{ ok, status, statusText, headers:{get}, json(), text() }>。
   * 只实现站点实际用到的部分。
   */
  if (typeof window.fetch !== 'function') {
    window.fetch = function (url, opts) {
      opts = opts || {};
      return new window.Promise(function (resolve, reject) {
        var xhr = new XMLHttpRequest();
        var method = (opts.method || 'GET').toUpperCase();

        try {
          xhr.open(method, url, true);
        } catch (e) {
          return reject(e);
        }

        // 带上 cookie（站点所有接口都靠它认身份）
        xhr.withCredentials = true;

        // 请求头
        var headers = opts.headers || {};
        for (var k in headers) {
          if (Object.prototype.hasOwnProperty.call(headers, k)) {
            try { xhr.setRequestHeader(k, headers[k]); } catch (e) { /* 某些头不允许设置 */ }
          }
        }

        xhr.onload = function () {
          var raw = xhr.responseText || '';
          var headerMap = {};
          // getResponseHeader 只给单个头，这里按需解析常用的
          var ct = xhr.getResponseHeader('content-type') || '';
          headerMap['content-type'] = ct;
          resolve({
            ok: xhr.status >= 200 && xhr.status < 300,
            status: xhr.status,
            statusText: xhr.statusText || '',
            url: url,
            headers: {
              get: function (name) {
                return headerMap[String(name).toLowerCase()] ||
                  xhr.getResponseHeader(name) || null;
              }
            },
            json: function () {
              return new window.Promise(function (res, rej) {
                try { res(raw ? JSON.parse(raw) : {}); }
                catch (e) { rej(e); }
              });
            },
            text: function () {
              return new window.Promise(function (res) { res(raw); });
            },
            clone: function () { return this; }
          });
        };

        xhr.onerror = function () { reject(new Error('network error')); };
        xhr.ontimeout = function () { reject(new Error('timeout')); };
        xhr.onabort = function () { reject(new Error('aborted')); };

        try { xhr.send(opts.body === undefined ? null : opts.body); }
        catch (e) { reject(e); }
      });
    };
  }

  /* ----------------------------------------------------------- Object.assign */
  if (typeof Object.assign !== 'function') {
    Object.assign = function (target) {
      if (target === null || target === undefined) {
        throw new TypeError('Cannot convert undefined or null to object');
      }
      var to = Object(target);
      for (var i = 1; i < arguments.length; i++) {
        var src = arguments[i];
        if (src === null || src === undefined) continue;
        for (var key in src) {
          if (Object.prototype.hasOwnProperty.call(src, key)) to[key] = src[key];
        }
      }
      return to;
    };
  }

  /* ------------------------------------------------------------- Array.from */
  if (typeof Array.from !== 'function') {
    Array.from = function (obj, mapFn) {
      if (obj === null || obj === undefined) {
        throw new TypeError('Array.from requires an array-like object');
      }
      var out = [];
      // 字符串按字符拆（够用；不处理代理对）
      if (typeof obj === 'string') {
        for (var i = 0; i < obj.length; i++) {
          out.push(mapFn ? mapFn(obj.charAt(i), i) : obj.charAt(i));
        }
        return out;
      }
      var len = obj.length >>> 0;
      for (var j = 0; j < len; j++) {
        out.push(mapFn ? mapFn(obj[j], j) : obj[j]);
      }
      return out;
    };
  }

  /* ------------------------------------------- String.prototype.includes 等 */
  if (!String.prototype.includes) {
    String.prototype.includes = function (search, start) {
      if (typeof start !== 'number') start = 0;
      return this.indexOf(search, start) !== -1;
    };
  }

  if (!String.prototype.startsWith) {
    String.prototype.startsWith = function (search, pos) {
      pos = pos || 0;
      return this.substring(pos, pos + String(search).length) === String(search);
    };
  }

  if (!String.prototype.endsWith) {
    String.prototype.endsWith = function (search) {
      var s = String(this);
      var t = String(search);
      return s.substring(s.length - t.length) === t;
    };
  }

  /* -------------------------------------------------------- URLSearchParams
   * 站点只用到构造 + get()，实现按这个范围来。
   */
  if (typeof window.URLSearchParams === 'undefined') {
    window.URLSearchParams = function (query) {
      var str = String(query || '');
      if (str.charAt(0) === '?') str = str.slice(1);
      this._map = {};
      if (!str) return;
      var parts = str.split('&');
      for (var i = 0; i < parts.length; i++) {
        if (!parts[i]) continue;
        var kv = parts[i].split('=');
        var k = decodeURIComponent(kv[0] || '');
        var v = decodeURIComponent(kv[1] || '');
        this._map[k] = v;
      }
    };
    window.URLSearchParams.prototype.get = function (k) {
      return Object.prototype.hasOwnProperty.call(this._map, k) ? this._map[k] : null;
    };
    window.URLSearchParams.prototype.has = function (k) {
      return Object.prototype.hasOwnProperty.call(this._map, k);
    };
  }

  /* ------------------------------------------------------------- Symbol
   * Babel 转译 async/await 时生成的 regenerator 运行时会用到 Symbol
   * （Symbol.iterator / toStringTag）。IE 没有 Symbol，这里给个最小实现：
   * 只要「存在且能用」，不追求真正的唯一性语义。
   */
  if (typeof window.Symbol === 'undefined') {
    var symbolCounter = 0;
    var SymbolShim = function (desc) {
      return '__sym_' + (desc || '') + '_' + (++symbolCounter);
    };
    SymbolShim['for'] = function (k) { return '__sym_for_' + k; };
    SymbolShim.keyFor = function (s) { return String(s).replace('__sym_for_', ''); };
    SymbolShim.iterator = '__sym_iterator';
    SymbolShim.toStringTag = '__sym_toStringTag';
    window.Symbol = SymbolShim;
  }

  /* ------------------------------------------------- Object.setPrototypeOf
   * 同样是 regenerator 运行时依赖。IE11 有 __proto__，IE9/10 用不了 ——
   * 退化成「改不动就返回原对象」，regenerator 只在初始化时用一次，
   * 失败也不影响后续的生成器逻辑。
   */
  if (typeof Object.setPrototypeOf !== 'function') {
    Object.setPrototypeOf = function (obj, proto) {
      try {
        obj.__proto__ = proto; // eslint-disable-line no-proto
      } catch (e) {
        /* 改不了就算了 */
      }
      return obj;
    };
  }

  if (typeof Object.getPrototypeOf !== 'function') {
    Object.getPrototypeOf = function (obj) {
      if (obj == null) throw new TypeError('Cannot convert undefined or null to object');
      return obj.__proto__ || obj.constructor.prototype || Object.prototype; // eslint-disable-line no-proto
    };
  }

  if (typeof Object.create !== 'function') {
    Object.create = function (proto, props) {
      var obj = {};
      if (proto !== null) {
        if (Object.setPrototypeOf) Object.setPrototypeOf(obj, proto);
        else obj.__proto__ = proto; // eslint-disable-line no-proto
      }
      if (props) {
        for (var k in props) {
          if (Object.prototype.hasOwnProperty.call(props, k) && props[k]) {
            obj[k] = props[k].value;
          }
        }
      }
      return obj;
    };
  }

  /* ---------------------------------------------------- Number.isFinite
   * 公告分页用它判断总数是否合法。IE 没有 → 抛 TypeError →
   * 整个分页渲染失败（公告列表出不来）。
   */
  if (typeof Number.isFinite !== 'function') {
    Number.isFinite = function (v) {
      return typeof v === 'number' && isFinite(v);
    };
  }

  if (typeof Number.isInteger !== 'function') {
    Number.isInteger = function (v) {
      return typeof v === 'number' && isFinite(v) && Math.floor(v) === v;
    };
  }

  if (typeof Number.isNaN !== 'function') {
    Number.isNaN = function (v) {
      return typeof v === 'number' && isNaN(v);
    };
  }

  /* ------------------------------------------------- requestAnimationFrame
   * 北京时间页的画布用它驱动重绘。IE9 没有 → ReferenceError → 整段脚本不执行。
   * 降级到 setTimeout(16ms) 即可，视觉效果差别可以忽略。
   */
  if (typeof window.requestAnimationFrame !== 'function') {
    window.requestAnimationFrame = function (cb) {
      return setTimeout(function () { cb(Date.now()); }, 16);
    };
  }
  if (typeof window.cancelAnimationFrame !== 'function') {
    window.cancelAnimationFrame = function (id) { clearTimeout(id); };
  }

  /* --------------------------------------------------------- 标记已补丁 */
  window.__dshLegacyPolyfilled = true;
})();
