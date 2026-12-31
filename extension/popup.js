/**
 * Cookie Guard — Popup UI Controller
 *
 * Uses safe DOM creation (createElement + textContent) instead of innerHTML
 * to avoid XSS when rendering untrusted cookie names, domains, or request URLs.
 */

'use strict';

const elements = {
  currentSite: document.getElementById('current-site'),
  allowlistBtn: document.getElementById('allowlist-btn'),
  cleanNowBtn: document.getElementById('clean-now-btn'),
  clearLogBtn: document.getElementById('clear-log-btn'),
  feedback: document.getElementById('feedback'),
  cookieCount: document.getElementById('cookie-count'),
  cookieList: document.getElementById('cookie-list'),
  requestList: document.getElementById('request-list'),
  blockedSection: document.getElementById('blocked-section'),
  blockedCount: document.getElementById('blocked-count'),
  blockedList: document.getElementById('blocked-list'),
};

let currentState = null;

function sendMessage(payload) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(payload, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(response);
    });
  });
}

function showFeedback(text) {
  if (!text) {
    elements.feedback.hidden = true;
    elements.feedback.textContent = '';
    return;
  }
  elements.feedback.hidden = false;
  elements.feedback.textContent = text;
}

function formatTimeAgo(timestamp) {
  const diffSec = Math.max(0, Math.floor((Date.now() - timestamp) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  return `${Math.floor(diffMin / 60)}h ago`;
}

function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function renderCookies(cookies, activeSite) {
  clearChildren(elements.cookieList);
  const flaggedCount = cookies.filter((c) => c.severity !== 'pass').length;
  elements.cookieCount.textContent = `${cookies.length} total · ${flaggedCount} flagged`;

  if (!activeSite) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'Open an HTTP/HTTPS tab to audit its cookies.';
    elements.cookieList.appendChild(empty);
    return;
  }

  if (cookies.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = `No cookies stored for ${activeSite}.`;
    elements.cookieList.appendChild(empty);
    return;
  }

  for (const cookie of cookies) {
    const row = document.createElement('div');
    row.className = 'row';

    const top = document.createElement('div');
    top.className = 'row-top';

    const name = document.createElement('span');
    name.className = 'mono';
    name.textContent = cookie.name;
    name.title = `${cookie.name} (${cookie.domain}${cookie.path})`;

    const status = document.createElement('span');
    if (cookie.severity === 'high') {
      status.className = 'sev-high';
      status.textContent = 'High risk';
    } else if (cookie.severity === 'medium') {
      status.className = 'sev-medium';
      status.textContent = 'Missing flag';
    } else {
      status.className = 'sev-pass';
      status.textContent = 'Protected';
    }

    top.appendChild(name);
    top.appendChild(status);
    row.appendChild(top);

    const detail = document.createElement('div');
    detail.className = 'flag-line';
    const parts = [];
    if (cookie.missing.length > 0) {
      parts.push(`Missing: ${cookie.missing.join(', ')}`);
    } else {
      parts.push('Secure · HttpOnly · SameSite set');
    }
    if (cookie.warnings.length > 0) {
      parts.push(cookie.warnings.join('; '));
    }
    detail.textContent = parts.join(' · ');
    row.appendChild(detail);

    elements.cookieList.appendChild(row);
  }
}

function renderRequests(activityLog, blocklist) {
  clearChildren(elements.requestList);
  const blockedDomains = new Set(blocklist.map((entry) => entry.domain));

  if (activityLog.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No suspicious cross-site URL tokens logged yet.';
    elements.requestList.appendChild(empty);
    return;
  }

  for (const item of activityLog.slice(0, 12)) {
    const row = document.createElement('div');
    row.className = 'row';

    const top = document.createElement('div');
    top.className = 'row-top';

    const target = document.createElement('span');
    target.className = 'mono';
    target.textContent = item.destHost;
    target.title = item.requestUrl;

    const isBlocked = blockedDomains.has(item.destSite) || blockedDomains.has(item.destHost);
    const blockBtn = document.createElement('button');
    blockBtn.type = 'button';
    if (isBlocked) {
      blockBtn.textContent = 'Blocked';
      blockBtn.disabled = true;
    } else {
      blockBtn.className = 'danger';
      blockBtn.textContent = 'Block domain';
      blockBtn.addEventListener('click', async () => {
        blockBtn.disabled = true;
        const res = await sendMessage({
          type: 'BLOCK_DOMAIN',
          domain: item.destSite || item.destHost,
          reason: `Flagged ${item.resourceType} token from ${item.sourceSite}`,
        });
        if (res?.ok) {
          showFeedback(`Blocked ${res.domain} via declarativeNetRequest.`);
          await refresh();
        } else {
          showFeedback(res?.error || 'Could not block domain.');
          blockBtn.disabled = false;
        }
      });
    }

    top.appendChild(target);
    top.appendChild(blockBtn);
    row.appendChild(top);

    const meta = document.createElement('div');
    meta.className = 'flag-line';
    const paramSummary = item.matchedParams.map((p) => `${p.param} (${p.kind}, ${p.length})`).join(', ');
    meta.textContent = `${item.sourceSite} -> ${item.resourceType} · ${paramSummary} · ${formatTimeAgo(item.timestamp)}`;
    row.appendChild(meta);

    elements.requestList.appendChild(row);
  }
}

function renderBlocked(blocklist) {
  clearChildren(elements.blockedList);
  elements.blockedSection.hidden = blocklist.length === 0;
  elements.blockedCount.textContent = `${blocklist.length} ${blocklist.length === 1 ? 'rule' : 'rules'}`;

  for (const entry of blocklist) {
    const row = document.createElement('div');
    row.className = 'row block-item';

    const label = document.createElement('span');
    label.className = 'mono';
    label.textContent = `${entry.domain} (rule #${entry.ruleId})`;

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.textContent = 'Unblock';
    removeBtn.addEventListener('click', async () => {
      removeBtn.disabled = true;
      await sendMessage({ type: 'UNBLOCK_DOMAIN', domain: entry.domain });
      showFeedback(`Removed dynamic block rule for ${entry.domain}.`);
      await refresh();
    });

    row.appendChild(label);
    row.appendChild(removeBtn);
    elements.blockedList.appendChild(row);
  }
}

async function refresh() {
  try {
    const data = await sendMessage({ type: 'GET_DASHBOARD_STATE' });
    if (!data?.ok) {
      showFeedback(data?.error || 'Unable to load extension state.');
      return;
    }
    currentState = data;

    elements.currentSite.textContent = data.activeSite || 'No web page';
    elements.allowlistBtn.disabled = !data.activeSite;
    if (data.isAllowlisted) {
      elements.allowlistBtn.textContent = 'Allowlisted';
      elements.allowlistBtn.classList.add('allow-active');
    } else {
      elements.allowlistBtn.textContent = 'Add to allowlist';
      elements.allowlistBtn.classList.remove('allow-active');
    }

    renderCookies(data.siteCookies || [], data.activeSite);
    renderRequests(data.activityLog || [], data.blocklist || []);
    renderBlocked(data.blocklist || []);
  } catch (err) {
    showFeedback(`Error: ${err.message}`);
  }
}

elements.allowlistBtn.addEventListener('click', async () => {
  if (!currentState?.activeSite) return;
  const res = await sendMessage({
    type: 'TOGGLE_ALLOWLIST',
    domain: currentState.activeSite,
  });
  if (res?.ok) {
    showFeedback(
      res.allowlisted
        ? `${res.domain} added to allowlist (cookies kept on cleanup).`
        : `${res.domain} removed from allowlist.`
    );
    await refresh();
  }
});

elements.cleanNowBtn.addEventListener('click', async () => {
  elements.cleanNowBtn.disabled = true;
  try {
    const res = await sendMessage({ type: 'CLEAN_NOW' });
    if (res?.ok) {
      showFeedback(
        `Removed ${res.removedCount} inactive cookie(s). Kept ${res.skippedOpen} open-tab and ${res.skippedAllowlist} allowlisted.`
      );
      await refresh();
    }
  } finally {
    elements.cleanNowBtn.disabled = false;
  }
});

elements.clearLogBtn.addEventListener('click', async () => {
  await sendMessage({ type: 'CLEAR_LOG' });
  showFeedback('Cleared flagged request log.');
  await refresh();
});

refresh();
