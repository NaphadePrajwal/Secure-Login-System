// Simple admin front-end logic.
// This expects backend endpoints:
// POST /api/admin_login  -> { username, password }  returns { success: true, token: "..." }
// GET  /api/locked_accounts  -> requires Authorization: Bearer <token>; returns [{id, username, lockedAt, reason}]
// POST /api/unlock_account -> { id } requires Authorization header, returns { success: true }

const loginSection = document.getElementById('login-section');
const dashboardSection = document.getElementById('dashboard-section');
const loginForm = document.getElementById('login-form');
const loginMsg = document.getElementById('login-msg');
const tableWrap = document.getElementById('table-wrap');
const logoutBtn = document.getElementById('logout-btn');

let authToken = null;

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  loginMsg.textContent = 'Logging in...';
  const username = document.getElementById('admin-name').value.trim();
  const password = document.getElementById('admin-pass').value;
  try {
    const res = await fetch('http://127.0.0.1:5000/api/admin_login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({username, password})
    });
    const data = await res.json();
    if (data && data.success && data.token) {
      authToken = data.token;
      loginMsg.textContent = 'Login successful';
      showDashboard();
    } else {
      loginMsg.textContent = data.message || 'Login failed';
    }
  } catch(err){
    console.error(err);
    loginMsg.textContent = 'Network error';
  }
});

logoutBtn.addEventListener('click', () => {
  authToken = null;
  dashboardSection.classList.add('hidden');
  loginSection.classList.remove('hidden');
  loginMsg.textContent = '';
  loginForm.reset();
  tableWrap.innerHTML = '';
});

async function showDashboard(){
  loginSection.classList.add('hidden');
  dashboardSection.classList.remove('hidden');
  await loadLockedAccounts();
}

async function loadLockedAccounts(){
  tableWrap.innerHTML = 'Loading locked accounts...';
  try {
    const res = await fetch('/api/locked_accounts', {
      headers: {'Authorization': authToken ? 'Bearer '+authToken : ''}
    });

    if (res.status === 401){
      tableWrap.innerHTML = '<p class="muted">Unauthorized. Please login again.</p>';
      return;
    }

    // allow non-JSON or empty responses to fall back gracefully
    let list = [];
    try {
      list = await res.json();
    } catch (e) {
      console.warn('Failed to parse locked_accounts JSON', e);
      list = [];
    }

    if (!Array.isArray(list)) list = [];

    // --- NEW: keep only permanently locked accounts ---
    const permOnly = list.filter(item => (item.lock_level === 'perm_locked' || item.lock_level === 'PERM_LOCKED' || item.lock_level === 'perm-locked'));

    if (permOnly.length === 0){
      tableWrap.innerHTML = '<p class="muted">No permanently locked accounts found.</p>';
      return;
    }

    const table = document.createElement('table');
    table.className = 'table';
    table.innerHTML = `<thead><tr><th>User ID</th><th>Username</th><th>Locked At</th><th>Reason</th><th>Action</th></tr></thead>`;
    const tbody = document.createElement('tbody');

    permOnly.forEach(item => {
      // Format lockedAt (server likely returns seconds). If it's milliseconds, remove *1000.
      let lockedAtStr = '';
      try {
        if (item.lockedAt) {
          const at = Number(item.lockedAt);
          if (!isNaN(at) && at > 1e10) {
            // probably milliseconds
            lockedAtStr = new Date(at).toLocaleString();
          } else if (!isNaN(at) && at > 0) {
            // probably seconds
            lockedAtStr = new Date(at * 1000).toLocaleString();
          }
        }
      } catch (e) { lockedAtStr = String(item.lockedAt || ''); }

      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${item.id || ''}</td>
                      <td>${item.username || ''}</td>
                      <td>${lockedAtStr}</td>
                      <td>${item.reason || ''}</td>
                      <td></td>`;
      const td = tr.querySelector('td:last-child');
      const btn = document.createElement('button');
      btn.textContent = 'Unlock';
      btn.className = 'unlock-btn';
      btn.addEventListener('click', () => unlockAccount(item.id, btn));
      td.appendChild(btn);
      tbody.appendChild(tr);
    });

    table.appendChild(tbody);
    tableWrap.innerHTML = '';
    tableWrap.appendChild(table);

  } catch(err){
    console.error(err);
    tableWrap.innerHTML = '<p class="muted">Failed to load locked accounts.</p>';
  }
}


async function unlockAccount(id, btn){
  if (!confirm('Unlock account ID '+id+'?')) return;
  btn.disabled = true;
  btn.textContent = 'Unlocking...';
  try {
    const res = await fetch('http://127.0.0.1:5000/api/unlock_account', {
      method: 'POST',
      headers: {'Content-Type':'application/json', 'Authorization': authToken ? 'Bearer '+authToken : ''},
      body: JSON.stringify({id})
    });
    const data = await res.json();
    if (data && data.success){
      btn.textContent = 'Unlocked';
      await loadLockedAccounts();
    } else {
      alert(data.message || 'Failed to unlock');
      btn.disabled = false;
      btn.textContent = 'Unlock';
    }
  } catch(err){
    console.error(err);
    alert('Network error');
    btn.disabled = false;
    btn.textContent = 'Unlock';
  }
}
