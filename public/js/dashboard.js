(() => {
  const $ = id => document.getElementById(id);

  const MAX_FILES = 15;
  const MAX_FILE_SIZE = 25 * 1024 * 1024;
  const ALLOWED_EXT = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp', '.pdf', '.doc', '.docx']);

  let currentUser = null;
  let myPrivateKey = null;
  let myPublicKey = sessionStorage.getItem('bcc_pub_spki') || null;
  let selectedFiles = [];
  let uploadRecipients = []; // [{ id, username, public_key }]
  let cachedOwned = [];
  let cachedShared = [];
  let activeShareFile = null;
  let pendingDownloadFile = null;

  function setMsg(el, text, ok = false) {
    el.textContent = text;
    el.className = 'msg' + (ok ? ' ok' : '');
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatDate(iso) {
    if (!iso) return 'Never';
    return new Date(iso).toLocaleString();
  }

  function getExt(name) {
    const idx = name.lastIndexOf('.');
    return idx >= 0 ? name.slice(idx).toLowerCase() : '';
  }

  function updateKeyStatus() {
    const badge = $('keyStatus');
    const profKey = $('profileKeyStat');
    if (myPrivateKey) {
      badge.textContent = 'Private Key Unlocked';
      badge.className = 'key-status ok';
      if (profKey) {
        profKey.textContent = 'Private Key Unlocked';
        profKey.className = 'stat-pill ok';
      }
    } else {
      badge.textContent = 'Key Locked';
      badge.className = 'key-status';
      if (profKey) {
        profKey.textContent = 'Key Locked';
        profKey.className = 'stat-pill';
      }
    }
  }

  async function ensureKeys() {
    if (!myPrivateKey) {
      myPrivateKey = await getSessionPrivateKey();
    }
    if (!myPublicKey) {
      const res = await fetch('/api/me/keys');
      if (res.ok) {
        const k = await res.json();
        myPublicKey = k.publicKey;
        sessionStorage.setItem('bcc_pub_spki', myPublicKey);
      }
    }
    updateKeyStatus();
    if (!myPrivateKey) {
      $('unlockModal').classList.remove('hidden');
      return false;
    }
    return true;
  }

  // Tabs
  function switchTab(tabId) {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tabId));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === tabId));
    if (tabId === 'filesTab') loadFiles();
    if (tabId === 'profileTab') loadProfile();
  }

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  $('userBadge').addEventListener('click', () => switchTab('profileTab'));

  // Logout
  $('logoutBtn').addEventListener('click', async () => {
    clearSessionKeys();
    await fetch('/api/logout', { method: 'POST' });
    location.href = '/';
  });

  // Unlock Modal
  $('unlockForm').addEventListener('submit', async e => {
    e.preventDefault();
    setMsg($('unlockMsg'), '');
    try {
      const res = await fetch('/api/me/keys');
      if (!res.ok) throw new Error('Could not retrieve key material.');
      const keysObj = await res.json();
      myPrivateKey = await unlockPrivateKey(keysObj, $('unlockPassword').value);
      myPublicKey = keysObj.publicKey;
      $('unlockPassword').value = '';
      $('unlockModal').classList.add('hidden');
      updateKeyStatus();
    } catch (err) {
      setMsg($('unlockMsg'), err.message || 'Incorrect password.');
    }
  });

  // Drag & Drop + File Picker
  const dropZone = $('dropZone');
  const fileInput = $('fileInput');

  dropZone.addEventListener('click', () => fileInput.click());
  dropZone.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
  dropZone.addEventListener('drop', e => {
    e.preventDefault();
    dropZone.classList.remove('dragover');
    addFiles(e.dataTransfer.files);
  });
  fileInput.addEventListener('change', () => {
    addFiles(fileInput.files);
    fileInput.value = '';
  });

  function addFiles(fileList) {
    setMsg($('uploadMsg'), '');
    for (const file of fileList) {
      if (selectedFiles.length >= MAX_FILES) {
        setMsg($('uploadMsg'), `Maximum ${MAX_FILES} files allowed per upload.`);
        break;
      }
      if (!ALLOWED_EXT.has(getExt(file.name))) {
        setMsg($('uploadMsg'), `Skipped "${file.name}": unsupported file type.`);
        continue;
      }
      if (file.size > MAX_FILE_SIZE) {
        setMsg($('uploadMsg'), `Skipped "${file.name}": exceeds 25 MB limit.`);
        continue;
      }
      if (!selectedFiles.some(f => f.name === file.name && f.size === file.size)) {
        selectedFiles.push(file);
      }
    }
    renderSelectedFiles();
  }

  function renderSelectedFiles() {
    const ul = $('selectedList');
    ul.innerHTML = '';
    selectedFiles.forEach((f, idx) => {
      const li = document.createElement('li');
      li.className = 'selected-item';
      const info = document.createElement('span');
      info.textContent = f.name;
      const sz = document.createElement('small');
      sz.textContent = formatBytes(f.size);
      info.appendChild(sz);

      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'remove-file';
      rm.textContent = 'Remove';
      rm.onclick = () => { selectedFiles.splice(idx, 1); renderSelectedFiles(); };

      li.append(info, rm);
      ul.appendChild(li);
    });
  }

  // Recipient search on upload form
  let searchTimer = null;
  $('uploadRecipientSearch').addEventListener('input', () => {
    clearTimeout(searchTimer);
    const q = $('uploadRecipientSearch').value.trim();
    if (!q) { $('uploadRecipientResults').innerHTML = ''; return; }
    searchTimer = setTimeout(async () => {
      const res = await fetch(`/api/users?q=${encodeURIComponent(q)}`);
      if (!res.ok) return;
      const { users } = await res.json();
      const box = $('uploadRecipientResults');
      box.innerHTML = '';
      users.forEach(u => {
        if (uploadRecipients.some(r => r.id === u.id)) return;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'recipient-option';
        btn.textContent = u.designation ? `${u.username} — ${u.designation}` : u.username;
        btn.onclick = () => {
          uploadRecipients.push(u);
          $('uploadRecipientSearch').value = '';
          box.innerHTML = '';
          renderUploadRecipients();
        };
        box.appendChild(btn);
      });
    }, 200);
  });

  function renderUploadRecipients() {
    const row = $('uploadSelectedRecipients');
    row.innerHTML = '';
    uploadRecipients.forEach((u, idx) => {
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.textContent = u.username;
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.textContent = '×';
      rm.onclick = () => { uploadRecipients.splice(idx, 1); renderUploadRecipients(); };
      chip.appendChild(rm);
      row.appendChild(chip);
    });
  }

  $('resetBtn').addEventListener('click', () => {
    selectedFiles = [];
    uploadRecipients = [];
    $('uploadForm').reset();
    $('uploadRecipientResults').innerHTML = '';
    renderSelectedFiles();
    renderUploadRecipients();
    setMsg($('uploadMsg'), '');
  });

  // Encrypt & Upload
  $('uploadForm').addEventListener('submit', async e => {
    e.preventDefault();
    setMsg($('uploadMsg'), '');
    if (selectedFiles.length === 0) return setMsg($('uploadMsg'), 'Select at least one file to upload.');
    if (!(await ensureKeys())) return;
    if (!myPublicKey) return setMsg($('uploadMsg'), 'Missing your public key. Please log in again.');

    const pwd = $('filePassword').value;
    if (pwd && pwd.length < 4) return setMsg($('uploadMsg'), 'Optional file password must be at least 4 characters.');

    const btn = $('uploadBtn');
    btn.disabled = true;
    setMsg($('uploadMsg'), 'Encrypting files in your browser…', true);

    try {
      const recipientKeys = [
        { recipientId: currentUser.id, publicKey: myPublicKey },
        ...uploadRecipients.map(r => ({ recipientId: r.id, publicKey: r.public_key }))
      ];

      const formData = new FormData();
      const metadata = [];
      const customDisplay = $('displayName').value.trim();
      const isPublic = $('fileVisibility').value === 'public';

      for (let i = 0; i < selectedFiles.length; i++) {
        const file = selectedFiles[i];
        const { encryptedBlob, iv, wrappedKeys, rawAesKeyB64 } = await encryptFileForRecipients(file, recipientKeys);
        formData.append('files', encryptedBlob, `encrypted-${i}.bin`);
        metadata.push({
          originalName: file.name,
          displayName: customDisplay ? (selectedFiles.length > 1 ? `${customDisplay} (${i + 1})` : customDisplay) : null,
          mimeType: file.type || 'application/octet-stream',
          originalSize: file.size,
          iv,
          wrappedKeys,
          publicFileKey: isPublic ? rawAesKeyB64 : null
        });
      }

      formData.append('metadata', JSON.stringify(metadata));
      formData.append('isPublic', isPublic ? 'true' : 'false');
      if ($('expiresAt').value) formData.append('expiresAt', new Date($('expiresAt').value).toISOString());
      if (pwd) formData.append('filePassword', pwd);

      setMsg($('uploadMsg'), 'Uploading encrypted files…', true);
      const res = await fetch('/api/files', { method: 'POST', body: formData });
      const data = await res.json();
      if (!res.ok) return setMsg($('uploadMsg'), data.error || 'Upload failed.');

      selectedFiles = [];
      uploadRecipients = [];
      $('uploadForm').reset();
      renderSelectedFiles();
      renderUploadRecipients();
      setMsg($('uploadMsg'), 'Files encrypted and uploaded successfully.', true);
      loadFiles();
      loadPublicFiles($('publicSearchInput').value.trim());
    } catch (err) {
      setMsg($('uploadMsg'), err.message || 'Encryption or upload failed.');
    } finally {
      btn.disabled = false;
    }
  });

  // Load Files
  async function loadFiles() {
    const res = await fetch('/api/files');
    if (!res.ok) return;
    const data = await res.json();
    cachedOwned = data.owned || [];
    cachedShared = data.shared || [];
    $('fileCountBadge').textContent = cachedOwned.length + cachedShared.length;
    renderOwnedFiles();
    renderSharedFiles();
  }

  $('refreshFilesBtn').addEventListener('click', loadFiles);

  function renderOwnedFiles() {
    const container = $('ownedFilesList');
    container.innerHTML = '';
    if (cachedOwned.length === 0) {
      container.innerHTML = '<div class="empty-state">No uploaded files yet. Use the Upload tab to encrypt and upload files.</div>';
      return;
    }
    cachedOwned.forEach(file => {
      const row = document.createElement('div');
      row.className = 'file-row';

      const meta = document.createElement('div');
      meta.className = 'file-meta';
      const title = document.createElement('div');
      title.className = 'file-title';
      title.textContent = file.display_name || file.original_name;

      const sub = document.createElement('div');
      sub.className = 'file-sub';
      const sharedNames = file.sharedWith.length ? ` · Shared with: ${file.sharedWith.map(s => s.username).join(', ')}` : '';
      const pwdTag = file.has_password ? ' · Password protected' : '';
      const expTag = file.expires_at ? ` · Expires: ${formatDate(file.expires_at)}` : '';
      sub.textContent = `${file.original_name} · ${formatBytes(file.size_bytes)}${pwdTag}${expTag}${sharedNames}`;

      meta.append(title, sub);

      const actions = document.createElement('div');
      actions.className = 'file-actions';

      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'btn sm';
      dlBtn.textContent = 'Decrypt & Download';
      dlBtn.onclick = () => startDownload(file);

      const shareBtn = document.createElement('button');
      shareBtn.type = 'button';
      shareBtn.className = 'btn ghost sm';
      shareBtn.textContent = 'Share';
      shareBtn.onclick = () => openShareModal(file);

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn danger sm';
      delBtn.textContent = 'Delete';
      delBtn.onclick = () => deleteFile(file.id);

      actions.append(dlBtn, shareBtn, delBtn);
      row.append(meta, actions);
      container.appendChild(row);
    });
  }

  function renderSharedFiles() {
    const container = $('sharedFilesList');
    container.innerHTML = '';
    if (cachedShared.length === 0) {
      container.innerHTML = '<div class="empty-state">No files have been shared with you yet.</div>';
      return;
    }
    cachedShared.forEach(file => {
      const row = document.createElement('div');
      row.className = 'file-row';

      const meta = document.createElement('div');
      meta.className = 'file-meta';
      const title = document.createElement('div');
      title.className = 'file-title';
      title.textContent = file.display_name || file.original_name;

      const sub = document.createElement('div');
      sub.className = 'file-sub';
      const pwdTag = file.has_password ? ' · Password protected' : '';
      const expTag = file.expires_at ? ` · Expires: ${formatDate(file.expires_at)}` : '';
      sub.textContent = `From: ${file.owner_username} · ${file.original_name} · ${formatBytes(file.size_bytes)}${pwdTag}${expTag}`;

      meta.append(title, sub);

      const actions = document.createElement('div');
      actions.className = 'file-actions';
      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'btn sm';
      dlBtn.textContent = 'Decrypt & Download';
      dlBtn.onclick = () => startDownload(file);

      actions.appendChild(dlBtn);
      row.append(meta, actions);
      container.appendChild(row);
    });
  }

  // Share Modal
  async function openShareModal(file) {
    if (!(await ensureKeys())) return;
    activeShareFile = file;
    $('shareFileName').textContent = `File: ${file.display_name || file.original_name}`;
    $('shareUserSearch').value = '';
    $('shareUserResults').innerHTML = '';
    setMsg($('shareMsg'), '');
    renderCurrentShares();
    $('shareModal').classList.remove('hidden');
  }

  $('closeShareModal').addEventListener('click', () => {
    $('shareModal').classList.add('hidden');
    activeShareFile = null;
  });

  function renderCurrentShares() {
    const box = $('currentSharesList');
    box.innerHTML = '';
    if (!activeShareFile || !activeShareFile.sharedWith.length) {
      box.innerHTML = '<span class="sub">Not shared with anyone yet.</span>';
      return;
    }
    activeShareFile.sharedWith.forEach(s => {
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.textContent = s.username;
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.title = 'Revoke access';
      rm.textContent = '×';
      rm.onclick = async () => {
        const res = await fetch(`/api/files/${activeShareFile.id}/share/${s.recipientId}`, { method: 'DELETE' });
        if (res.ok) {
          activeShareFile.sharedWith = activeShareFile.sharedWith.filter(x => x.recipientId !== s.recipientId);
          renderCurrentShares();
          renderOwnedFiles();
        }
      };
      chip.appendChild(rm);
      box.appendChild(chip);
    });
  }

  let modalSearchTimer = null;
  $('shareUserSearch').addEventListener('input', () => {
    clearTimeout(modalSearchTimer);
    const q = $('shareUserSearch').value.trim();
    if (!q) { $('shareUserResults').innerHTML = ''; return; }
    modalSearchTimer = setTimeout(async () => {
      const res = await fetch(`/api/users?q=${encodeURIComponent(q)}`);
      if (!res.ok) return;
      const { users } = await res.json();
      const box = $('shareUserResults');
      box.innerHTML = '';
      if (users.length === 0) {
        box.innerHTML = '<span class="sub">No matching users found.</span>';
        return;
      }
      users.forEach(u => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'recipient-option';
        btn.textContent = u.designation ? `Share with ${u.username} (${u.designation})` : `Share with ${u.username}`;
        btn.onclick = () => shareWithUser(u);
        box.appendChild(btn);
      });
    }, 200);
  });

  async function shareWithUser(user) {
    if (!activeShareFile || !myPrivateKey) return;
    setMsg($('shareMsg'), 'Wrapping file key for recipient…', true);
    try {
      const wrappedFileKey = await wrapAesKeyForRecipient(
        activeShareFile.wrapped_file_key,
        myPrivateKey,
        user.public_key
      );
      const res = await fetch(`/api/files/${activeShareFile.id}/share`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recipientId: user.id, wrappedFileKey })
      });
      const data = await res.json();
      if (!res.ok) return setMsg($('shareMsg'), data.error || 'Could not share file.');

      if (!activeShareFile.sharedWith.some(s => s.recipientId === user.id)) {
        activeShareFile.sharedWith.push({ recipientId: user.id, username: user.username });
      }
      $('shareUserSearch').value = '';
      $('shareUserResults').innerHTML = '';
      renderCurrentShares();
      renderOwnedFiles();
      setMsg($('shareMsg'), `Shared with ${user.username}.`, true);
    } catch (err) {
      setMsg($('shareMsg'), err.message || 'Key wrapping failed.');
    }
  }

  // Download & Decrypt
  async function startDownload(file) {
    if (!file.isPublic && !(await ensureKeys())) return;
    if (file.has_password) {
      pendingDownloadFile = file;
      $('downloadFilePassword').value = '';
      setMsg($('filePwdMsg'), '');
      $('filePwdModal').classList.remove('hidden');
      return;
    }
    await executeDownload(file, '');
  }

  $('closeFilePwdModal').addEventListener('click', () => {
    $('filePwdModal').classList.add('hidden');
    pendingDownloadFile = null;
  });

  $('filePwdForm').addEventListener('submit', async e => {
    e.preventDefault();
    if (!pendingDownloadFile) return;
    const ok = await executeDownload(pendingDownloadFile, $('downloadFilePassword').value, $('filePwdMsg'));
    if (ok) {
      $('filePwdModal').classList.add('hidden');
      pendingDownloadFile = null;
    }
  });

  async function executeDownload(file, filePassword, errTarget) {
    try {
      const res = await fetch(`/api/files/${file.id}/download`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filePassword })
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        const msg = data.error || 'Download denied.';
        if (errTarget) setMsg(errTarget, msg);
        else alert(msg);
        return false;
      }
      const headerKey = res.headers.get('X-File-Key');
      const encryptedBuf = await res.arrayBuffer();
      const plainBlob = file.isPublic
        ? await decryptWithRawAesKey(encryptedBuf, file.iv, headerKey || file.public_file_key, file.mime_type)
        : await decryptDownloadedFile(encryptedBuf, file.iv, file.wrapped_file_key, myPrivateKey, file.mime_type);

      const url = URL.createObjectURL(plainBlob);
      const a = document.createElement('a');
      a.href = url;
      a.download = file.original_name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      return true;
    } catch {
      const msg = 'Decryption failed. Your private key or the file data may be invalid.';
      if (errTarget) setMsg(errTarget, msg);
      else alert(msg);
      return false;
    }
  }

  async function deleteFile(fileId) {
    if (!confirm('Delete this encrypted file permanently?')) return;
    const res = await fetch(`/api/files/${fileId}`, { method: 'DELETE' });
    if (res.ok) {
      loadFiles();
      loadPublicFiles($('publicSearchInput').value.trim());
    }
  }

  // Public Files
  async function loadPublicFiles(query = '') {
    const url = query ? `/api/files/public?q=${encodeURIComponent(query)}` : '/api/files/public';
    const res = await fetch(url);
    if (!res.ok) return;
    const { files } = await res.json();
    renderPublicFiles(files || []);
  }

  function renderPublicFiles(files) {
    const tbody = $('publicFilesBody');
    tbody.innerHTML = '';
    if (files.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">No public files found.</td></tr>';
      return;
    }
    files.forEach(file => {
      const tr = document.createElement('tr');

      const nameTd = document.createElement('td');
      const nameWrap = document.createElement('div');
      nameWrap.className = 'pub-name-cell';
      nameWrap.textContent = file.display_name || file.original_name;
      if (file.has_password) {
        const lock = document.createElement('span');
        lock.className = 'lock-badge';
        lock.title = 'Password protected';
        lock.textContent = '🔒';
        nameWrap.appendChild(lock);
      }
      nameTd.appendChild(nameWrap);

      const upTd = document.createElement('td');
      upTd.textContent = formatDate(file.created_at);

      const expTd = document.createElement('td');
      expTd.textContent = file.expires_at ? formatDate(file.expires_at) : 'N/A';

      const actTd = document.createElement('td');
      const actWrap = document.createElement('div');
      actWrap.className = 'pub-actions';

      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.className = 'btn sm';
      dlBtn.textContent = 'Download';
      dlBtn.onclick = () => startDownload({ ...file, isPublic: true });
      actWrap.appendChild(dlBtn);

      if (file.is_owner) {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn danger sm';
        delBtn.textContent = 'Delete';
        delBtn.onclick = () => deleteFile(file.id);
        actWrap.appendChild(delBtn);
      }
      actTd.appendChild(actWrap);

      tr.append(nameTd, upTd, expTd, actTd);
      tbody.appendChild(tr);
    });
  }

  $('publicSearchForm').addEventListener('submit', e => {
    e.preventDefault();
    loadPublicFiles($('publicSearchInput').value.trim());
  });

  $('publicClearBtn').addEventListener('click', () => {
    $('publicSearchInput').value = '';
    loadPublicFiles('');
  });

  // Profile
  async function loadProfile() {
    const res = await fetch('/api/profile');
    if (!res.ok) return;
    const data = await res.json();
    if (data.profile) renderProfile(data.profile, data.stats || {});
  }

  function renderProfile(profile, stats) {
    const displayTitle = profile.fullName || profile.username;
    const initials = displayTitle
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 2)
      .map(part => part[0].toUpperCase())
      .join('') || profile.username.slice(0, 2).toUpperCase();

    $('profileAvatar').textContent = initials;
    $('profileHeroName').textContent = displayTitle;

    const desigBadge = $('profileDesignationBadge');
    if (profile.designation) {
      desigBadge.textContent = profile.designation;
      desigBadge.classList.remove('hidden');
    } else {
      desigBadge.textContent = '';
      desigBadge.classList.add('hidden');
    }

    const joined = profile.createdAt ? new Date(profile.createdAt).toLocaleDateString() : '—';
    const deptPart = profile.department ? ` · ${profile.department}` : '';
    $('profileHeroMeta').textContent = `@${profile.username} · ${profile.email}${deptPart} · Member since ${joined}`;

    $('profileOwnedStat').textContent = `${stats.ownedCount ?? cachedOwned.length} Uploaded`;
    $('profileSharedStat').textContent = `${stats.sharedCount ?? cachedShared.length} Shared With Me`;
    updateKeyStatus();

    $('profUsername').value = profile.username || '';
    $('profEmail').value = profile.email || '';
    $('profFullName').value = profile.fullName || '';
    $('profDesignation').value = profile.designation || '';
    $('profDepartment').value = profile.department || '';
    $('profPhone').value = profile.phone || '';
    $('profBio').value = profile.bio || '';
  }

  $('profileForm').addEventListener('submit', async e => {
    e.preventDefault();
    setMsg($('profileMsg'), '');
    const btn = $('saveProfileBtn');
    btn.disabled = true;

    try {
      const res = await fetch('/api/profile', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: $('profUsername').value.trim(),
          email: $('profEmail').value.trim(),
          fullName: $('profFullName').value.trim(),
          designation: $('profDesignation').value.trim(),
          department: $('profDepartment').value.trim(),
          phone: $('profPhone').value.trim(),
          bio: $('profBio').value.trim()
        })
      });
      const data = await res.json();
      if (!res.ok) return setMsg($('profileMsg'), data.error || 'Could not update profile.');

      currentUser.username = data.profile.username;
      $('userBadge').textContent = data.profile.username;
      renderProfile(data.profile, { ownedCount: cachedOwned.length, sharedCount: cachedShared.length });
      setMsg($('profileMsg'), 'Profile updated successfully.', true);
    } catch {
      setMsg($('profileMsg'), 'Network error while saving profile.');
    } finally {
      btn.disabled = false;
    }
  });

  $('passwordForm').addEventListener('submit', async e => {
    e.preventDefault();
    setMsg($('passwordMsg'), '');

    const currentPassword = $('currentPassword').value;
    const newPassword = $('newPassword').value;
    const confirmNewPassword = $('confirmNewPassword').value;

    if (!currentPassword) return setMsg($('passwordMsg'), 'Enter your current password.');
    if (newPassword.length < 8) return setMsg($('passwordMsg'), 'New password must be at least 8 characters.');
    if (newPassword !== confirmNewPassword) return setMsg($('passwordMsg'), 'New passwords do not match.');
    if (!(await ensureKeys())) return setMsg($('passwordMsg'), 'Unlock your private key first.');

    const btn = $('savePasswordBtn');
    btn.disabled = true;
    setMsg($('passwordMsg'), 'Re-encrypting private key and updating password…', true);

    try {
      const rewrapped = await reencryptPrivateKey(newPassword);
      const res = await fetch('/api/profile/password', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          currentPassword,
          newPassword,
          ...rewrapped
        })
      });
      const data = await res.json();
      if (!res.ok) return setMsg($('passwordMsg'), data.error || 'Could not update password.');

      $('passwordForm').reset();
      setMsg($('passwordMsg'), 'Password and encryption key updated successfully.', true);
    } catch (err) {
      setMsg($('passwordMsg'), err.message || 'Could not update password.');
    } finally {
      btn.disabled = false;
    }
  });

  // Boot
  (async () => {
    const meRes = await fetch('/api/me');
    if (!meRes.ok) { location.href = '/'; return; }
    currentUser = await meRes.json();
    $('userBadge').textContent = currentUser.username;
    await ensureKeys();
    await Promise.all([loadFiles(), loadPublicFiles(), loadProfile()]);
  })();
})();
