// NodeSeek 签到 Cloudflare Worker
// 使用 2captcha 解决 Turnstile 验证码
//
// 环境变量配置：
// user: 用户名，多个账户用&分割，如：user1&user2
// pass: 密码，多个密码用&分割，如：pass1&pass2（与user一一对应）
// CAPTCHA_API_KEY: 2captcha API密钥 (必填)
// CAPTCHA_API_URL: 2captcha API地址 (可选，默认 https://api.2captcha.com)
// NS_COOKIE: 已有的Cookie，多个用&分割（可选，如果提供则跳过登录；空槽位保留以免错位）
// NS_RANDOM: 是否随机鸡腿，true/false（可选，默认 true）
// CHECKIN_SECRET: 手动触发 /checkin 的密钥（必填，请求头 x-checkin-secret）
// BotToken: Telegram Bot Token（可选，与 ChatID 同时配置才发送通知）
// ChatID: Telegram Chat ID（可选，用于接收通知）

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(handleScheduled(env));
  }
};

function secretsMatch(provided, expected) {
  if (!provided || !expected) {
    return false;
  }
  const providedBytes = new TextEncoder().encode(provided);
  const expectedBytes = new TextEncoder().encode(expected);
  let difference = providedBytes.length ^ expectedBytes.length;
  const length = Math.max(providedBytes.length, expectedBytes.length);
  for (let i = 0; i < length; i++) {
    difference |= (providedBytes[i] || 0) ^ (expectedBytes[i] || 0);
  }
  return difference === 0;
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 25000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await globalThis.fetch(url, { ...options, signal: controller.signal });
  } catch (error) {
    if (error && error.name === 'AbortError') {
      throw new Error(`请求超时（${timeoutMs / 1000}秒）`);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function parseList(value) {
  if (!value || !value.trim()) return [];
  const parts = value.split('&').map(v => v.trim());
  while (parts.length && !parts[parts.length - 1]) parts.pop();
  return parts;
}

async function handleRequest(request, env) {
  const url = new URL(request.url);

  if (url.pathname === '/checkin' && request.method === 'POST') {
    // 手动触发会消耗验证码服务并发送通知，必须鉴权。
    // 未配置密钥时直接禁用手动触发，定时任务不受影响。
    if (!env.CHECKIN_SECRET) {
      return new Response(JSON.stringify({ success: false, message: '手动触发未启用' }), {
        status: 503,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    if (!secretsMatch(request.headers.get('x-checkin-secret') || '', env.CHECKIN_SECRET)) {
      return new Response(JSON.stringify({ success: false, message: '未授权' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    const result = await performCheckin(env);
    return new Response(JSON.stringify(result), {
      status: result.success ? 200 : 500,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  return new Response('NodeSeek 签到服务运行中', { status: 200 });
}

async function handleScheduled(env) {
  await performCheckin(env);
}

// ==================== 2captcha 验证码解决器 ====================

class TwoCaptchaSolver {
  constructor(apiKey, apiBaseUrl = 'https://api.2captcha.com') {
    this.apiKey = apiKey;
    const baseUrl = String(apiBaseUrl || 'https://api.2captcha.com').trim().replace(/\/+$/, '');
    this.createTaskUrl = `${baseUrl}/createTask`;
    this.getResultUrl = `${baseUrl}/getTaskResult`;
    this.maxRetries = 40; // 最大重试次数（2分钟）
    this.retryInterval = 3000; // 重试间隔（3秒）
  }

  /**
   * 解决 Turnstile 验证码
   * @param {string} url - 网站URL
   * @param {string} sitekey - 网站密钥
   * @returns {Promise<string>} 验证令牌
   */
  async solve(url, sitekey) {
    try {
      console.log('开始创建验证码任务...');
      const taskId = await this._createTask(url, sitekey);

      if (!taskId) {
        throw new Error('创建任务失败：未返回任务ID');
      }

      console.log(`任务已创建，ID: ${taskId}`);
      console.log('等待验证码解决...');

      const token = await this._getTaskResult(taskId);
      console.log('✅ 验证码解决成功');

      return token;
    } catch (error) {
      console.error(`❌ 验证码解决失败: ${error.message}`);
      throw error;
    }
  }

  /**
   * 创建验证码任务
   */
  async _createTask(url, sitekey) {
    const data = {
      clientKey: this.apiKey,
      task: {
        type: 'TurnstileTaskProxyless',
        websiteURL: url,
        websiteKey: sitekey
      },
      softId: 0 // 可以设置为你的软件ID
    };

    try {
      const response = await fetchWithTimeout(this.createTaskUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(data)
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }

      const result = await response.json();

      if (result.errorId === 0) {
        return result.taskId;
      } else {
        throw new Error(`API错误 (${result.errorId}): ${result.errorDescription || result.errorCode || '未知错误'}`);
      }
    } catch (error) {
      if (error.message.includes('API错误')) {
        throw error;
      }
      throw new Error(`创建任务请求失败: ${error.message}`);
    }
  }

  /**
   * 获取任务结果（轮询）
   */
  async _getTaskResult(taskId) {
    const data = {
      clientKey: this.apiKey,
      taskId: taskId
    };

    for (let attempt = 1; attempt <= this.maxRetries; attempt++) {
      try {
        const response = await fetchWithTimeout(this.getResultUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify(data)
        });

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}: ${response.statusText}`);
        }

        const result = await response.json();

        if (result.errorId !== 0) {
          throw new Error(`API错误 (${result.errorId}): ${result.errorDescription || result.errorCode || '未知错误'}`);
        }

        const status = result.status;

        if (status === 'ready') {
          const token = result.solution?.token;
          if (!token) {
            throw new Error('解决成功但未返回令牌');
          }
          return token;
        } else if (status === 'processing') {
          console.log(`[${attempt}/${this.maxRetries}] 验证码处理中...`);
          await this._sleep(this.retryInterval);
        } else {
          throw new Error(`未知状态: ${status}`);
        }
      } catch (error) {
        if (error.message.includes('API错误') || error.message.includes('未知状态')) {
          throw error;
        }

        if (attempt === this.maxRetries) {
          throw new Error(`获取结果失败: ${error.message}`);
        }

        console.log(`获取结果请求失败，重试中... (${attempt}/${this.maxRetries})`);
        await this._sleep(this.retryInterval);
      }
    }

    throw new Error(`验证码解决超时（已重试${this.maxRetries}次）`);
  }

  _sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

// ==================== NodeSeek 签到逻辑 ====================

/**
 * 执行签到主流程
 */
async function performCheckin(env) {
  const users = env.user || '';
  const passwords = env.pass || '';
  const captchaApiKey = env.CAPTCHA_API_KEY || '';
  const captchaApiUrl = env.CAPTCHA_API_URL || 'https://api.2captcha.com';
  const nsCookies = env.NS_COOKIE || '';
  const botToken = env.BotToken || '';
  const chatId = env.ChatID || '';

  // 验证必要参数
  if (!users || !passwords) {
    const errorMsg = '❌ 未配置 user 或 pass 环境变量';
    console.error(errorMsg);
    await sendTelegramMessage(errorMsg, botToken, chatId);
    return { success: false, message: errorMsg };
  }

  if (!captchaApiKey) {
    const errorMsg = '❌ 未配置 CAPTCHA_API_KEY 环境变量';
    console.error(errorMsg);
    await sendTelegramMessage(errorMsg, botToken, chatId);
    return { success: false, message: errorMsg };
  }

  const userList = parseList(users);
  const passList = parseList(passwords);
  const cookieList = parseList(nsCookies);
  const nsRandomRaw = String(env.NS_RANDOM || 'true').trim().toLowerCase();
  const nsRandom = nsRandomRaw === 'false' ? 'false' : 'true';
  if (!['true', 'false'].includes(nsRandomRaw)) {
    console.warn(`NS_RANDOM 配置无效: ${nsRandomRaw}，将使用 true`);
  }

  if (
    userList.length !== passList.length ||
    userList.some(u => !u) ||
    passList.some(p => !p) ||
    cookieList.length > userList.length
  ) {
    const errorMsg = '❌ user、pass 与 NS_COOKIE 的数量或空槽位不匹配，请检查 & 分隔配置';
    console.error(errorMsg);
    await sendTelegramMessage(errorMsg, botToken, chatId);
    return { success: false, message: errorMsg };
  }

  const results = [];
  const allMessages = [];

  for (let i = 0; i < userList.length; i++) {
    const user = userList[i].trim();
    const password = passList[i].trim();
    const existingCookie = cookieList[i] || '';

    console.log(`\n=== 处理账户 ${i + 1}: ${user} ===`);

    try {
      // 尝试使用现有 Cookie 签到
      let cookie = existingCookie;
      let loginAttempted = false;

      if (cookie) {
        console.log('使用现有 Cookie 尝试签到...');
        const signResult = await sign(cookie, nsRandom);

        if (signResult.success) {
          const msg = `账户${i + 1}(${user}): ✅ ${signResult.message}`;
          results.push({ success: true, message: msg });
          allMessages.push(msg);
          continue;
        } else if (signResult.needLogin) {
          console.log('Cookie 已失效，需要重新登录');
          loginAttempted = true;
        } else {
          // 403、网络或服务端错误不触发重新登录，并明确记为失败。
          throw new Error(signResult.message || '签到失败');
        }
      }

      // 需要登录
      if (!cookie || loginAttempted) {
        console.log('开始登录流程...');
        const loginResult = await sessionLogin(user, password, captchaApiKey, captchaApiUrl);

        if (!loginResult.success) {
          throw new Error(loginResult.message);
        }

        cookie = loginResult.cookie;
        console.log('✅ 登录成功，开始签到...');

        // 使用新 Cookie 签到
        const signResult = await sign(cookie, nsRandom);

        if (signResult.success) {
          const msg = `账户${i + 1}(${user}): ✅ ${signResult.message} (已重新登录)`;
          results.push({ success: true, message: msg });
          allMessages.push(msg);
        } else {
          throw new Error(signResult.message);
        }
      }
    } catch (error) {
      const errorMsg = `账户${i + 1}(${user}): ❌ ${error.message}`;
      results.push({ success: false, message: errorMsg });
      allMessages.push(errorMsg);
      console.error(errorMsg);
    }
  }

  // 发送汇总消息到 Telegram
  const successCount = results.filter(r => r.success).length;
  const totalCount = results.length;
  const summaryMsg = `🔔 NodeSeek 签到结果 (${successCount}/${totalCount})\n\n${allMessages.join('\n')}`;

  await sendTelegramMessage(summaryMsg, botToken, chatId);

  return {
    // 任一账号失败都应让手动触发和外部监控看到失败，而不是部分成功也报成功。
    success: results.length > 0 && results.every(r => r.success),
    results: results,
    message: summaryMsg
  };
}

/**
 * 登录并获取 Cookie
 */
async function sessionLogin(user, password, captchaApiKey, captchaApiUrl) {
  try {
    // 1. 解决验证码
    console.log('正在使用 2captcha 解决验证码...');
    const solver = new TwoCaptchaSolver(captchaApiKey, captchaApiUrl);

    const token = await solver.solve(
      'https://www.nodeseek.com/signIn.html',
      '0x4AAAAAAAaNy7leGjewpVyR'
    );

    console.log('验证码令牌已获取');

    // 2. 提交登录请求
    const loginData = {
      username: user,
      password: password,
      token: token,
      source: 'turnstile'
    };

    const response = await fetchWithTimeout('https://www.nodeseek.com/api/account/signIn', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
        'Accept': 'application/json, text/plain, */*',
        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
        'Origin': 'https://www.nodeseek.com',
        'Referer': 'https://www.nodeseek.com/signIn.html'
      },
      body: JSON.stringify(loginData)
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}: ${response.statusText}`);
    }

    const data = await response.json();

    if (data.success) {
      // 提取 Cookie。优先用 getSetCookie()，避免 Expires 日期中的逗号
      // 把一个 Cookie 拆碎；旧环境再退回单个 set-cookie 头。
      let setCookies = [];
      if (typeof response.headers.getSetCookie === 'function') {
        setCookies = response.headers.getSetCookie();
      } else if (response.headers.get('set-cookie')) {
        setCookies = [response.headers.get('set-cookie')];
      }
      const cookie = setCookies
        .map(c => c.trim().split(';')[0])
        .filter(Boolean)
        .join('; ');
      if (!cookie) {
        throw new Error('登录接口返回成功，但未获得 Cookie');
      }

      console.log(`✅ 登录成功: ${data.message || '登录成功'}`);

      return {
        success: true,
        cookie: cookie,
        message: data.message || '登录成功'
      };
    } else {
      throw new Error(data.message || '登录失败');
    }
  } catch (error) {
    console.error(`❌ 登录失败: ${error.message}`);
    return {
      success: false,
      message: `登录失败: ${error.message}`
    };
  }
}

/**
 * 执行签到
 */
async function sign(cookie, nsRandom = 'true') {
  if (!cookie) {
    return { success: false, needLogin: true, message: '无有效Cookie' };
  }

  try {
    const random = nsRandom === 'false' ? 'false' : 'true';
    const response = await fetchWithTimeout(
      `https://www.nodeseek.com/api/attendance?random=${random}`,
      {
        method: 'POST',
        headers: {
          'Cookie': cookie,
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
          'Accept': 'application/json, text/plain, */*',
          'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
          'Origin': 'https://www.nodeseek.com',
          'Referer': 'https://www.nodeseek.com/'
        }
      }
    );

    if (response.status === 401 || response.status === 404) {
      return { success: false, needLogin: true, message: 'Cookie已失效' };
    }
    if (response.status === 403 || response.status === 429 || response.status >= 500) {
      // 403/限流/服务端错误不触发重新登录，避免浪费验证码费用。
      return {
        success: false,
        needLogin: false,
        message: `签到请求失败: HTTP ${response.status}`
      };
    }

    let data;
    try {
      data = await response.json();
    } catch {
      return {
        success: false,
        needLogin: false,
        message: `签到响应不是 JSON (HTTP ${response.status})`
      };
    }
    const msg = String(data.message || '');

    if (msg.includes('已完成签到') || msg.includes('已经签到')) {
      return { success: true, needLogin: false, message: msg };
    }
    if (data.success || msg.includes('鸡腿')) {
      return { success: true, needLogin: false, message: msg };
    }
    if (
      data.status === 401 || data.status === 404 ||
      msg.includes('请先登录') || msg.includes('未登录') ||
      msg.includes('登录已过期') || msg.includes('Cookie已失效')
    ) {
      return { success: false, needLogin: true, message: msg || 'Cookie已失效' };
    }
    return {
      success: false,
      needLogin: false,
      message: msg || `签到失败 (HTTP ${response.status})`
    };
  } catch (error) {
    console.error(`❌ 签到失败: ${error.message}`);
    return { success: false, needLogin: false, message: error.message };
  }
}

// ==================== Telegram 通知 ====================

/**
 * 发送 Telegram 消息
 */
async function sendTelegramMessage(message, botToken, chatId) {
  if (!botToken || !chatId) {
    console.log('未同时配置 BotToken 和 ChatID，跳过 Telegram 通知');
    return;
  }

  const now = new Date();
  const formattedTime = now.toLocaleString('zh-CN', {
    timeZone: 'Asia/Shanghai',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });

  const fullMessage = `执行时间: ${formattedTime}\n\n${message}`;

  try {
    // 只使用官方 Telegram API，不把消息和 Chat ID 发给第三方代理。
    const url = `https://api.telegram.org/bot${botToken}/sendMessage`;
    const response = await fetchWithTimeout(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        chat_id: chatId,
        text: fullMessage
      })
    });

    if (response.ok) {
      console.log('✅ Telegram 消息发送成功');
    } else {
      const errorText = await response.text();
      console.error('❌ Telegram 消息发送失败:', response.status, errorText);
    }
  } catch (error) {
    console.error('❌ 发送 Telegram 消息时出错:', error.message);
  }
}
