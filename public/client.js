const socket = io();

// --- STATE APLIKASI ---
const DEFAULT_ROOM = '#global';
let myNick = '';
let myUid = '';             // ID stabil dari server (tetap sama walau koneksi putus-sambung)
let sessionToken = '';      // Token rahasia untuk sambung ulang sesi
let sessionActive = false;  // true hanya saat sudah login/resume dan terhubung
let currentChannel = DEFAULT_ROOM; // Channel yang terakhir aktif (untuk daftar user di panel kanan)
let activeWindow = DEFAULT_ROOM;   // Nama channel ('#...') atau uid user untuk PM

const channels = {};        // { '#global': { logs: [] }, '#lokal': { logs: [] } }
const roomUsersMap = {};    // { '#global': [ { id, nickname, publicKey } ] }
let lastActiveChannels = []; // Cache daftar channel dari server untuk render ulang sidebar
const privateChats = {};    // { uid: { nick, logs: [] } }
const roomPasswords = {};   // { '#channel': 'password' } hanya di memori, untuk masuk kembali setelah reconnect

// --- MODUL E2EE (WEB CRYPTO API) ---
let myKeyPair = null;
let myPublicJwk = null;
const userPublicKeys = {};   // { uid: JWK }
const sharedSecrets = {};    // { uid: CryptoKey }
const fingerprintCache = {}; // { "crv.x.y": "ABCD 1234 ..." }

async function generateMyKeys() {
    myKeyPair = await window.crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        true,
        ['deriveKey']
    );
    myPublicJwk = await window.crypto.subtle.exportKey('jwk', myKeyPair.publicKey);
    return myPublicJwk;
}

async function getSharedKey(targetId, targetPublicKeyJwk) {
    if (sharedSecrets[targetId]) return sharedSecrets[targetId];

    const importedPubKey = await window.crypto.subtle.importKey(
        'jwk',
        targetPublicKeyJwk,
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        []
    );

    const aesKey = await window.crypto.subtle.deriveKey(
        { name: 'ECDH', public: importedPubKey },
        myKeyPair.privateKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );

    sharedSecrets[targetId] = aesKey;
    return aesKey;
}

// Ciphertext & IV dikirim sebagai data biner (Uint8Array) supaya gambar 2 MB tidak membengkak
async function encryptText(targetId, plainText) {
    const aesKey = await getSharedKey(targetId, userPublicKeys[targetId]);
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(plainText);

    const encryptedBuffer = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        aesKey,
        encoded
    );

    return {
        ciphertext: new Uint8Array(encryptedBuffer),
        iv
    };
}

async function decryptText(fromId, fromPublicKeyJwk, ciphertext, iv) {
    if (!registerPeerKey(fromId, fromPublicKeyJwk)) {
        throw new Error('KEY_CHANGED');
    }
    const aesKey = await getSharedKey(fromId, userPublicKeys[fromId]);

    const decryptedBuffer = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: new Uint8Array(iv) },
        aesKey,
        new Uint8Array(ciphertext)
    );

    return new TextDecoder().decode(decryptedBuffer);
}

// Simpan public key lawan bicara. Kalau kunci untuk uid yang sama tiba-tiba berubah,
// itu tanda server/jaringan dimanipulasi: kunci lama dipertahankan dan user diperingatkan.
function samePublicKey(a, b) {
    return Boolean(a && b && a.crv === b.crv && a.x === b.x && a.y === b.y);
}

function registerPeerKey(uid, jwk) {
    if (!jwk || uid === myUid) return true;
    const known = userPublicKeys[uid];
    if (!known) {
        userPublicKeys[uid] = jwk;
        return true;
    }
    if (samePublicKey(known, jwk)) return true;

    addPmSystemLine(
        uid,
        '⚠ PERINGATAN: kunci enkripsi user ini berubah di tengah sesi. Server atau jaringan mungkin dimanipulasi. Kunci baru ditolak.',
        'msg-warn'
    );
    return false;
}

// Sidik jari (fingerprint) kunci publik, untuk dibandingkan lewat jalur lain (telepon/tatap muka)
async function getFingerprint(jwk) {
    const id = `${jwk.crv}.${jwk.x}.${jwk.y}`;
    if (fingerprintCache[id]) return fingerprintCache[id];

    const digest = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(id));
    const hex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase()
        .slice(0, 32);
    const pretty = hex.match(/.{4}/g).join(' ');
    fingerprintCache[id] = pretty;
    return pretty;
}

// Buang semua cache kunci milik satu user (dipakai saat user benar-benar sudah hilang)
function forgetPeer(uid) {
    delete userPublicKeys[uid];
    delete sharedSecrets[uid];
}

// --- HELPER KEAMANAN, FORMAT & AUDIO ---
function isChannelWindow(win) {
    return typeof win === 'string' && win.startsWith('#');
}

function getChannelTabId(room) {
    return `tab-ch-${room.slice(1)}`;
}

function escapeHTML(str) {
    if (typeof str !== 'string') return '';
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    };
    return str.replace(/[&<>"']/g, (tag) => map[tag]);
}

function formatNick(name) {
    return escapeHTML('<' + name + '>');
}

function getTime(ts) {
    return new Date(ts || Date.now()).toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' });
}

function playMentionSound() {
    try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        const ctx = new AudioCtx();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();

        osc.type = 'sine';
        osc.frequency.setValueAtTime(880, ctx.currentTime);
        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.18);

        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.18);
    } catch (e) {
        // Abaikan jika browser memblokir autoplay audio
    }
}

function formatChannelMessage(sender, rawText, ts) {
    const isAction = rawText.toLowerCase().startsWith('/me ') && rawText.trim().length > 4;
    const cleanBody = isAction ? rawText.slice(4).trim() : rawText;

    let safeHtml = escapeHTML(cleanBody);

    let isMentionedMe = false;
    safeHtml = safeHtml.replace(/(^|\s)(@[a-zA-Z0-9_-]{2,20})/g, (match, space, mentionTag) => {
        const mentionedName = mentionTag.slice(1);
        if (mentionedName.toLowerCase() === myNick.toLowerCase()) {
            isMentionedMe = true;
        }
        return `${space}<span class="mention-tag">${mentionTag}</span>`;
    });

    const rowClass = isMentionedMe ? 'msg-line msg-mentioned-me' : 'msg-line';
    const time = getTime(ts);

    if (isAction) {
        return {
            isMentionedMe,
            html: `<div class="${rowClass} msg-action"><span class="msg-time">[${time}]</span>* ${escapeHTML(sender)} ${safeHtml}</div>`
        };
    }

    return {
        isMentionedMe,
        html: `<div class="${rowClass}"><span class="msg-time">[${time}]</span><span class="msg-nick">${formatNick(sender)}</span> ${safeHtml}</div>`
    };
}

function sysLine(text, cls = 'msg-sys') {
    return `<div class="msg-line ${cls}">${escapeHTML(text)}</div>`;
}

// --- ELEMEN DOM ---
const loginScreen = document.getElementById('login-screen');
const chatScreen = document.getElementById('chat-screen');
const loginForm = document.getElementById('login-form');
const loginError = document.getElementById('login-error');
const tabBar = document.getElementById('tab-bar');
const chatMessages = document.getElementById('chat-messages');
const userList = document.getElementById('user-list');
const channelList = document.getElementById('channel-list');
const messageForm = document.getElementById('message-form');
const messageInput = document.getElementById('message-input');
const imageFileInput = document.getElementById('image-file-input');
const btnPickImage = document.getElementById('btn-pick-image');
const btnTheme = document.getElementById('btn-theme');
const emojiPicker = document.getElementById('emoji-picker');
const btnEmoji = document.getElementById('btn-emoji');
const connBanner = document.getElementById('conn-banner');

function showConnBanner(text) {
    connBanner.textContent = text;
    connBanner.classList.remove('hidden');
}

function hideConnBanner() {
    connBanner.classList.add('hidden');
}

function updateNickLabel() {
    document.getElementById('my-nick-label').textContent = `<${myNick}>`;
}

// --- PENGATURAN TEMA KLASIK vs DARK MODE ---
function applySavedTheme() {
    const saved = localStorage.getItem('anonim_theme');
    if (saved === 'classic') {
        document.body.classList.add('classic-theme');
        if (btnTheme) btnTheme.textContent = '🌙 Gelap';
    }
}

function toggleTheme() {
    const isClassic = document.body.classList.toggle('classic-theme');
    localStorage.setItem('anonim_theme', isClassic ? 'classic' : 'dark');
    if (btnTheme) btnTheme.textContent = isClassic ? '🌙 Gelap' : '☀️ Klasik';
}
applySavedTheme();

// --- DAFTAR EMOJI CEPAT ---
const quickEmojis = [
    '😀', '😂', '🤣', '😊', '😍', '😎', '🤔', '😭',
    '👍', '👎', '👏', '🙏', '🔥', '❤️', '🎉', '☕',
    '💻', '🚀', '✨', '💯', '👀', '🤝', '😅', '😴'
];

if (emojiPicker && btnEmoji) {
    quickEmojis.forEach((em) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'emoji-btn';
        btn.textContent = em;
        btn.onclick = () => {
            messageInput.value += em;
            messageInput.focus();
        };
        emojiPicker.appendChild(btn);
    });

    btnEmoji.addEventListener('click', (e) => {
        e.stopPropagation();
        emojiPicker.classList.toggle('hidden');
    });

    document.addEventListener('click', (e) => {
        if (!emojiPicker.contains(e.target) && e.target !== btnEmoji) {
            emojiPicker.classList.add('hidden');
        }
    });
}

// --- KONTROL RESPONSIVE & PERANGKAT SENTUH ---
function toggleUserDrawer() {
    document.getElementById('user-panel').classList.toggle('open');
    document.getElementById('drawer-backdrop').classList.toggle('hidden');
}

const isTouchDevice = 'ontouchstart' in window || navigator.maxTouchPoints > 0;
if (isTouchDevice) {
    document.getElementById('panel-hint').textContent = 'Tap nama user untuk PM';
}

// --- HELPER LOG: channel & PM ---
function pushChannelLog(room, html) {
    const ch = channels[room];
    if (!ch) return;
    ch.logs.push(html);
    if (activeWindow === room) {
        renderMessages();
    } else {
        const tab = document.getElementById(getChannelTabId(room));
        if (tab) tab.classList.add('unread');
    }
}

function pushPmLog(uid, html) {
    const pm = privateChats[uid];
    if (!pm) return;
    pm.logs.push(html);
    if (activeWindow === uid) {
        renderMessages();
    } else {
        const tab = document.getElementById(`tab-pm-${uid}`);
        if (tab) tab.classList.add('unread');
    }
}

// Catatan sistem di tab PM; kalau tab-nya tidak ada, jatuh ke log channel aktif
function addPmSystemLine(uid, text, cls = 'msg-sys') {
    if (privateChats[uid]) {
        pushPmLog(uid, sysLine(text, cls));
    } else {
        pushChannelLog(currentChannel, sysLine(text, cls));
    }
}

// Catatan sistem di jendela yang sedang aktif
function addNoticeToActive(text) {
    if (isChannelWindow(activeWindow)) pushChannelLog(activeWindow, sysLine(text));
    else addPmSystemLine(activeWindow, text);
}

// --- 1. ANTI-BOT CHALLENGE, LOGIN & SAMBUNG ULANG ---
socket.on('login challenge', ({ question, error }) => {
    if (error) {
        loginError.textContent = error;
        return;
    }
    document.getElementById('captcha-question').textContent = question;
    document.getElementById('captcha-input').value = '';
});

// Riwayat pesan terakhir channel dari server (dikirim saat masuk / sambung ulang)
function loadChannelHistory(room, history) {
    ensureChannel(room);
    const logs = channels[room].logs;
    logs.length = 0;
    if (Array.isArray(history) && history.length > 0) {
        logs.push(sysLine(`* Riwayat pesan terakhir di ${room}`));
        history.forEach((m) => {
            if (!m || typeof m.sender !== 'string' || typeof m.text !== 'string') return;
            logs.push(formatChannelMessage(m.sender, m.text, m.ts).html);
        });
        logs.push(sysLine('* ── akhir riwayat ──'));
    }
}

function applyJoinedRoom(room, history, keepWindow = false) {
    ensureChannel(room);
    loadChannelHistory(room, history);
    if (keepWindow && activeWindow !== room) {
        const tab = document.getElementById(getChannelTabId(room));
        if (tab) tab.classList.add('unread');
        renderChannelList();
    } else {
        switchToChannel(room);
    }
}

loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const nick = document.getElementById('nickname-input').value;
    const captchaInput = document.getElementById('captcha-input').value;
    const honeypot = document.getElementById('hp-website').value;

    try {
        const publicKey = await generateMyKeys();
        socket.emit('login', { nickname: nick, publicKey, captchaInput, honeypot }, (res) => {
            if (!res.success) {
                loginError.textContent = res.message;
                return;
            }
            loginError.textContent = '';
            myNick = res.nickname;
            myUid = res.uid;
            sessionToken = res.token;
            sessionActive = true;
            updateNickLabel();
            applyJoinedRoom(res.room, res.history);

            loginScreen.classList.add('hidden');
            chatScreen.classList.remove('hidden');
            messageInput.focus();
        });
    } catch (err) {
        loginError.textContent = 'Browser tidak mendukung Web Crypto (Gunakan HTTPS atau localhost).';
    }
});

// Kembali ke layar login dan buang semua state sesi (dipakai saat sesi kedaluwarsa atau /exit & /quit)
function resetToLogin(message) {
    sessionToken = '';
    sessionActive = false;
    myNick = '';
    myUid = '';
    myKeyPair = null;
    myPublicJwk = null;

    Object.keys(privateChats).forEach((id) => {
        const tab = document.getElementById(`tab-pm-${id}`);
        if (tab) tab.remove();
        delete privateChats[id];
    });

    Object.keys(channels).forEach((room) => {
        if (room !== DEFAULT_ROOM) {
            const tab = document.getElementById(getChannelTabId(room));
            if (tab) tab.remove();
        }
        delete channels[room];
    });

    [roomUsersMap, userPublicKeys, sharedSecrets, roomPasswords].forEach((obj) => {
        Object.keys(obj).forEach((k) => delete obj[k]);
    });
    lastActiveChannels = [];

    chatMessages.innerHTML = '';
    userList.innerHTML = '';
    channelList.innerHTML = '';
    document.getElementById('user-count').textContent = '0';

    activeWindow = DEFAULT_ROOM;
    currentChannel = DEFAULT_ROOM;
    const globalTab = document.getElementById(getChannelTabId(DEFAULT_ROOM));
    if (globalTab) {
        globalTab.classList.add('active');
        globalTab.classList.remove('unread');
    }

    hideConnBanner();
    chatScreen.classList.add('hidden');
    loginScreen.classList.remove('hidden');
    loginError.textContent = message || '';
    document.getElementById('nickname-input').focus();
}

function resumeSession() {
    const openExtraRooms = Object.keys(channels).filter((r) => r !== DEFAULT_ROOM);

    socket.emit('resume', { token: sessionToken }, (res) => {
        if (!res || !res.success) {
            resetToLogin((res && res.message) || 'Sesi berakhir. Silakan login ulang.');
            return;
        }

        sessionActive = true;
        hideConnBanner();
        myNick = res.nickname;
        myUid = res.uid;
        updateNickLabel();

        loadChannelHistory(res.room, res.history);
        pushChannelLog(res.room, sysLine('* Tersambung kembali ke server.'));

        // Gabung kembali ke semua channel tambahan yang tab-nya masih terbuka
        openExtraRooms.forEach((room) => {
            socket.emit('join room', { room, password: roomPasswords[room] || '' }, (r) => {
                if (r && r.success && !r.alreadyJoined) {
                    applyJoinedRoom(r.room, r.history, true);
                } else if (r && !r.success) {
                    removeLocalChannel(room);
                    pushChannelLog(DEFAULT_ROOM, sysLine(`* Tidak bisa masuk kembali ke ${room}: ${r.message}`));
                }
            });
        });
    });
}

socket.on('disconnect', (reason) => {
    if (!sessionToken) return;
    sessionActive = false;
    showConnBanner('⚠ Koneksi terputus. Mencoba menyambung kembali...');
    // Server yang memutus: socket.io tidak mencoba lagi sendiri, jadi dicoba manual
    if (reason === 'io server disconnect') {
        setTimeout(() => socket.connect(), 2000);
    }
});

socket.on('connect', () => {
    if (sessionToken && !sessionActive) resumeSession();
});

// --- 2. MANAJEMEN CHANNEL (MULTI-CHANNEL: PUBLIK & PRIVAT BER-PASSWORD) ---
function createChannelTab(room) {
    const existing = document.getElementById(getChannelTabId(room));
    if (existing) return existing;

    const btn = document.createElement('button');
    btn.id = getChannelTabId(room);
    btn.className = 'tab tab-ch';

    const label = document.createElement('span');
    label.textContent = room;
    btn.appendChild(label);

    // Khusus #global tidak boleh ada tombol close
    if (room !== DEFAULT_ROOM) {
        const closeBtn = document.createElement('span');
        closeBtn.className = 'tab-close';
        closeBtn.textContent = '×';
        closeBtn.title = `Tinggalkan ${room}`;
        closeBtn.onclick = (e) => {
            e.stopPropagation();
            leaveChannel(room);
        };
        btn.appendChild(closeBtn);
    }

    btn.onclick = () => switchToChannel(room);

    // Sisipkan tab channel sebelum tab PM pertama agar urutan tab rapi
    const firstPmTab = tabBar.querySelector('.tab-pm');
    if (firstPmTab) tabBar.insertBefore(btn, firstPmTab);
    else tabBar.appendChild(btn);

    return btn;
}

function ensureChannel(room) {
    if (!channels[room]) {
        channels[room] = { logs: [] };
    }
    createChannelTab(room);
}

function removeLocalChannel(room) {
    if (room === DEFAULT_ROOM) return;
    const tab = document.getElementById(getChannelTabId(room));
    if (tab) tab.remove();

    delete channels[room];
    delete roomUsersMap[room];
    delete roomPasswords[room];

    if (activeWindow === room) {
        switchToChannel(DEFAULT_ROOM);
    } else if (currentChannel === room) {
        currentChannel = DEFAULT_ROOM;
        renderRoomUsers(DEFAULT_ROOM);
        renderChannelList();
    } else {
        renderChannelList();
    }
}

function leaveChannel(room) {
    if (room === DEFAULT_ROOM) return;

    if (!sessionActive) {
        removeLocalChannel(room);
        return;
    }

    socket.emit('leave room', room, (res) => {
        if (!res || !res.success) {
            if (res && res.message) alert(res.message);
            return;
        }
        removeLocalChannel(room);
    });
}

function requestJoinRoom(roomName, password = '') {
    if (!sessionActive) {
        addNoticeToActive('* Belum tersambung ke server, coba lagi sebentar.');
        return;
    }

    let targetRoom = roomName.trim().toLowerCase();
    if (!targetRoom.startsWith('#')) targetRoom = '#' + targetRoom;

    // Jika sudah tergabung di channel ini, cukup pindah tab tanpa notifikasi server
    if (channels[targetRoom]) {
        switchToChannel(targetRoom);
        return;
    }

    socket.emit('join room', { room: targetRoom, password }, (res) => {
        if (!res.success) {
            if (res.needPassword) {
                const enteredPass = prompt(`Channel ${res.room} terkunci 🔒. Masukkan password:`);
                if (enteredPass !== null) {
                    requestJoinRoom(res.room, enteredPass);
                }
            } else {
                alert(res.message);
            }
            return;
        }

        if (res.alreadyJoined) {
            switchToChannel(res.room);
            return;
        }

        if (password) roomPasswords[res.room] = password;
        else delete roomPasswords[res.room];
        applyJoinedRoom(res.room, res.history);
    });
}

function promptCreateChannel() {
    const roomName = prompt('Masukkan nama channel baru (contoh: #rahasia):');
    if (!roomName || !roomName.trim()) return;

    const password = prompt('Masukkan password channel (kosongkan jika ingin publik):') || '';
    requestJoinRoom(roomName, password);

    if (window.innerWidth <= 768) toggleUserDrawer();
}

// --- 3. MANAJEMEN TAB & RENDER LAYAR CHAT ---
function renderMessages() {
    const logs = isChannelWindow(activeWindow)
        ? (channels[activeWindow]?.logs || [])
        : (privateChats[activeWindow]?.logs || []);

    chatMessages.innerHTML = logs.join('');
    chatMessages.scrollTop = chatMessages.scrollHeight;
}

function renderRoomUsers(room) {
    const usersInRoom = roomUsersMap[room] || [];
    document.getElementById('user-count').textContent = usersInRoom.length;
    userList.innerHTML = '';

    usersInRoom.forEach((u) => {
        const isSelf = u.id === myUid;
        const div = document.createElement('div');
        div.className = `user-item ${isSelf ? 'self' : ''}`;
        div.textContent = isSelf ? `@${u.nickname} (Kamu)` : `@${u.nickname}`;

        if (!isSelf) {
            const triggerPM = () => {
                openPrivateChat(u.id, u.nickname);
                if (window.innerWidth <= 768) toggleUserDrawer();
            };
            div.addEventListener(isTouchDevice ? 'click' : 'dblclick', triggerPM);
        }
        userList.appendChild(div);
    });
}

function renderChannelList() {
    channelList.innerHTML = '';

    lastActiveChannels.forEach((ch) => {
        const div = document.createElement('div');
        const isCurrent = ch.name === currentChannel && isChannelWindow(activeWindow);
        const isJoined = Boolean(channels[ch.name]);
        div.className = `channel-item ${isCurrent ? 'active-ch' : ''} ${isJoined ? 'joined-ch' : ''}`.trim();

        const nameSpan = document.createElement('span');
        nameSpan.textContent = ch.locked ? `🔒 ${ch.name}` : ch.name;

        const countSpan = document.createElement('span');
        countSpan.textContent = `(${ch.count})`;
        countSpan.style.fontSize = '11px';

        div.appendChild(nameSpan);
        div.appendChild(countSpan);

        div.onclick = () => {
            if (channels[ch.name]) {
                switchToChannel(ch.name);
            } else {
                requestJoinRoom(ch.name, roomPasswords[ch.name] || '');
            }
            if (window.innerWidth <= 768) toggleUserDrawer();
        };

        channelList.appendChild(div);
    });
}

function switchToChannel(room = DEFAULT_ROOM) {
    if (!channels[room]) ensureChannel(room);

    currentChannel = room;
    activeWindow = room;
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    const tab = document.getElementById(getChannelTabId(room));
    if (tab) {
        tab.classList.add('active');
        tab.classList.remove('unread');
    }

    renderMessages();
    renderRoomUsers(room);
    renderChannelList();
    messageInput.focus();
}

function createPmTab(targetId, targetNick) {
    const btn = document.createElement('button');
    btn.id = `tab-pm-${targetId}`;
    btn.className = 'tab tab-pm';

    const label = document.createElement('span');
    label.textContent = `🔒 @${targetNick}`;

    const closeBtn = document.createElement('span');
    closeBtn.className = 'tab-close';
    closeBtn.textContent = '×';
    closeBtn.title = 'Tutup chat';
    closeBtn.onclick = (e) => {
        e.stopPropagation();
        closePrivateChat(targetId);
    };

    btn.appendChild(label);
    btn.appendChild(closeBtn);
    btn.onclick = () => openPrivateChat(targetId, privateChats[targetId]?.nick || targetNick);
    tabBar.appendChild(btn);
}

// Tutup tab PM secara senyap tanpa mengirim notifikasi ke channel maupun lawan bicara
function closePrivateChat(targetId) {
    const pmTab = document.getElementById(`tab-pm-${targetId}`);
    if (pmTab) pmTab.remove();

    delete privateChats[targetId];

    if (activeWindow === targetId) {
        switchToChannel(currentChannel);
    }
}

// Pastikan sesi PM (data + tab) ada; kalau baru dibuat, tampilkan sidik jari kunci
function ensurePm(targetId, targetNick) {
    if (privateChats[targetId]) return;

    privateChats[targetId] = {
        nick: targetNick,
        logs: [sysLine(`* Sesi Private Chat terenkripsi E2EE dengan ${targetNick}`)]
    };
    createPmTab(targetId, targetNick);
    showFingerprints(targetId);
}

async function showFingerprints(uid) {
    const pm = privateChats[uid];
    if (!pm) return;

    const peerKey = userPublicKeys[uid];
    if (!peerKey || !myPublicJwk) {
        addPmSystemLine(uid, '* Kunci enkripsi user ini tidak tersedia (mungkin sudah offline).');
        return;
    }

    try {
        const [mine, theirs] = await Promise.all([getFingerprint(myPublicJwk), getFingerprint(peerKey)]);
        pushPmLog(uid, sysLine(`* Sidik jari kuncimu: ${mine}`));
        pushPmLog(uid, sysLine(`* Sidik jari kunci ${pm.nick}: ${theirs}`));
        pushPmLog(uid, sysLine('* Verifikasi lewat jalur lain (telepon/tatap muka): lawan bicara harus melihat dua nilai yang sama di layarnya. Ketik /fp untuk menampilkan lagi.'));
    } catch (err) {
        console.error('Gagal menghitung sidik jari:', err);
    }
}

function openPrivateChat(targetId, targetNick) {
    if (targetId === myUid) return;

    ensurePm(targetId, targetNick);

    activeWindow = targetId;
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    const pmTab = document.getElementById(`tab-pm-${targetId}`);
    pmTab.classList.add('active');
    pmTab.classList.remove('unread');

    renderMessages();
    renderChannelList();
    messageInput.focus();
}

// --- 4. KIRIM PESAN TEKS, PERINTAH /exit, /quit, /nick, /j & /fp ---
function pmEchoHtml(plainHtml) {
    return `<div class="msg-line"><span class="msg-time">[${getTime()}]</span><span class="msg-nick" style="color:#f472b6">${formatNick(myNick)}</span> ${plainHtml}</div>`;
}

// Enkripsi lalu kirim PM (teks/gambar). Pesan baru muncul di layar pengirim setelah server mengonfirmasi terkirim.
async function sendPrivate(eventName, targetId, plain, echoHtml) {
    if (!userPublicKeys[targetId]) {
        addPmSystemLine(targetId, '* User sudah offline, pesan tidak terkirim.');
        return;
    }

    let payload;
    try {
        payload = await encryptText(targetId, plain);
    } catch (err) {
        console.error('Gagal mengenkripsi:', err);
        addPmSystemLine(targetId, '* Gagal mengenkripsi pesan, tidak terkirim.');
        return;
    }

    socket.emit(eventName, { targetId, ciphertext: payload.ciphertext, iv: payload.iv }, (res) => {
        if (!privateChats[targetId]) return; // tab sudah ditutup
        if (!res || !res.success) {
            addPmSystemLine(targetId, `* Tidak terkirim: ${(res && res.message) || 'tidak ada respons dari server.'}`);
            return;
        }
        pushPmLog(targetId, echoHtml);
    });
}

function handleExitCommand() {
    const confirmed = confirm('Apakah kamu yakin ingin keluar dari aplikasi AnOnim?');
    if (!confirmed) return;

    if (sessionActive) {
        socket.emit('logout', () => {
            resetToLogin('');
        });
    } else {
        resetToLogin('');
    }
}

messageForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const text = messageInput.value.trim();
    if (!text) return;

    const lower = text.toLowerCase();

    // Perintah /exit atau /quit (berfungsi di room chat maupun private chat)
    if (lower === '/exit' || lower === '/quit') {
        messageInput.value = '';
        handleExitCommand();
        return;
    }

    if (!sessionActive) {
        addNoticeToActive('* Belum tersambung ke server. Pesan tidak dikirim, tunggu sampai tersambung kembali.');
        return;
    }

    // Perintah /nick NamaBaru
    if (lower.startsWith('/nick ')) {
        const requestedNick = text.slice(6).trim().split(/\s+/)[0];
        if (requestedNick) {
            socket.emit('change nick', requestedNick, (res) => {
                if (!res.success) {
                    alert(res.message);
                    return;
                }
                myNick = res.newNick;
                updateNickLabel();
            });
        }
        messageInput.value = '';
        return;
    }

    // Perintah /fp (di tab PM): tampilkan sidik jari kunci untuk verifikasi
    if (lower === '/fp') {
        if (isChannelWindow(activeWindow)) {
            addNoticeToActive('* /fp dipakai di tab Private Chat untuk memverifikasi kunci enkripsi lawan bicara.');
        } else {
            showFingerprints(activeWindow);
        }
        messageInput.value = '';
        return;
    }

    // Perintah /j #nama-channel [password]
    if (lower.startsWith('/j ')) {
        const parts = text.slice(3).trim().split(/\s+/);
        const targetRoom = parts[0];
        const roomPassword = parts[1] || '';
        if (targetRoom) {
            requestJoinRoom(targetRoom, roomPassword);
        }
    } else if (isChannelWindow(activeWindow)) {
        socket.emit('channel message', { room: activeWindow, text });
    } else {
        const targetId = activeWindow;
        await sendPrivate('private message', targetId, text, pmEchoHtml(escapeHTML(text)));
    }

    messageInput.value = '';
});

// --- 5. KIRIM GAMBAR VIA TOMBOL ICON (MAKS 2 MB) ---
const MAX_IMAGE_BYTES = 2 * 1024 * 1024; // 2 MB

btnPickImage.addEventListener('click', () => {
    imageFileInput.value = '';
    imageFileInput.click();
});

function isSafeImageDataUrl(url) {
    return typeof url === 'string' && /^data:image\/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(url);
}

function imgHtml(dataUrl) {
    return `<div class="chat-img-wrap"><img src="${dataUrl}" class="chat-img" alt="Gambar" onclick="window.open(this.src)"></div>`;
}

imageFileInput.addEventListener('change', () => {
    const file = imageFileInput.files[0];
    if (!file) return;

    if (!file.type.startsWith('image/')) {
        alert('File yang dipilih harus berupa gambar (JPG, PNG, GIF, atau WebP).');
        return;
    }

    if (file.size > MAX_IMAGE_BYTES) {
        alert(`Ukuran gambar terlalu besar (${(file.size / 1024 / 1024).toFixed(2)} MB). Maksimal adalah 2 MB.`);
        return;
    }

    if (!sessionActive) {
        addNoticeToActive('* Belum tersambung ke server. Gambar tidak dikirim.');
        return;
    }

    const targetWindow = activeWindow;
    const reader = new FileReader();
    reader.onload = async () => {
        const dataUrl = reader.result;
        if (!isSafeImageDataUrl(dataUrl)) {
            alert('Format gambar tidak didukung (gunakan PNG, JPG, GIF, atau WebP).');
            return;
        }

        if (isChannelWindow(targetWindow)) {
            socket.emit('channel image', { room: targetWindow, imageDataUrl: dataUrl });
        } else {
            await sendPrivate(
                'private image',
                targetWindow,
                dataUrl,
                pmEchoHtml(imgHtml(dataUrl))
            );
        }
    };
    reader.readAsDataURL(file);
});

// --- 6. EVENT DARI SERVER ---
socket.on('system message', (payload) => {
    const room = typeof payload === 'object' && payload.room ? payload.room : currentChannel;
    const msg = typeof payload === 'object' ? payload.text : payload;
    pushChannelLog(
        room,
        `<div class="msg-line msg-sys"><span class="msg-time">[${getTime()}]</span>${escapeHTML(msg)}</div>`
    );
});

socket.on('channel message', ({ room, sender, text, ts }) => {
    const targetRoom = room || currentChannel;
    const { isMentionedMe, html } = formatChannelMessage(sender, text, ts);

    if (isMentionedMe && sender.toLowerCase() !== myNick.toLowerCase()) {
        playMentionSound();
    }

    pushChannelLog(targetRoom, html);
});

socket.on('channel image', ({ room, sender, imageDataUrl }) => {
    if (!isSafeImageDataUrl(imageDataUrl)) return;
    const targetRoom = room || currentChannel;

    pushChannelLog(
        targetRoom,
        `<div class="msg-line">
            <span class="msg-time">[${getTime()}]</span><span class="msg-nick">${formatNick(sender)}</span>
            ${imgHtml(imageDataUrl)}
        </div>`
    );
});

// Gagal dekripsi / kunci berubah: beri tahu user di tab PM, bukan hanya di console
function reportReceiveFailure(fromId, fromNick, err, what) {
    console.error(`Gagal memproses ${what}:`, err);
    ensurePm(fromId, fromNick);
    if (err && err.message === 'KEY_CHANGED') {
        addPmSystemLine(fromId, `* ${what} dari ${fromNick} ditolak karena kunci enkripsinya berubah.`, 'msg-warn');
    } else {
        addPmSystemLine(fromId, `* Gagal mendekripsi ${what} dari ${fromNick} (kunci tidak cocok atau data rusak).`, 'msg-warn');
    }
}

socket.on('private message', async ({ fromId, fromNick, fromPublicKey, ciphertext, iv }) => {
    try {
        const plainText = await decryptText(fromId, fromPublicKey, ciphertext, iv);
        ensurePm(fromId, fromNick);
        pushPmLog(
            fromId,
            `<div class="msg-line"><span class="msg-time">[${getTime()}]</span><span class="msg-nick" style="color:#f472b6">${formatNick(fromNick)}</span> ${escapeHTML(plainText)}</div>`
        );
    } catch (err) {
        reportReceiveFailure(fromId, fromNick, err, 'pesan');
    }
});

socket.on('private image', async ({ fromId, fromNick, fromPublicKey, ciphertext, iv }) => {
    try {
        const decryptedDataUrl = await decryptText(fromId, fromPublicKey, ciphertext, iv);
        ensurePm(fromId, fromNick);

        if (!isSafeImageDataUrl(decryptedDataUrl)) {
            addPmSystemLine(fromId, `* Gambar dari ${fromNick} ditolak (format tidak didukung atau tidak aman).`, 'msg-warn');
            return;
        }

        pushPmLog(
            fromId,
            `<div class="msg-line">
                <span class="msg-time">[${getTime()}]</span><span class="msg-nick" style="color:#f472b6">${formatNick(fromNick)}</span>
                ${imgHtml(decryptedDataUrl)}
            </div>`
        );
    } catch (err) {
        reportReceiveFailure(fromId, fromNick, err, 'gambar');
    }
});

socket.on('user renamed', ({ id, newNick }) => {
    if (privateChats[id]) {
        privateChats[id].nick = newNick;
        const tab = document.getElementById(`tab-pm-${id}`);
        const pmTabLabel = tab && tab.querySelector('span');
        if (pmTabLabel) pmTabLabel.textContent = `🔒 @${newNick}`;
    }
});

// User benar-benar hilang (sesinya berakhir di server): buang cache kunci & beri tahu di tab PM
socket.on('user gone', ({ id }) => {
    forgetPeer(id);
    if (privateChats[id]) {
        pushPmLog(id, sysLine(`* ${privateChats[id].nick} sudah offline. Pesan tidak bisa dikirim lagi.`));
    }
});

socket.on('active channels', (channelItems) => {
    lastActiveChannels = Array.isArray(channelItems) ? channelItems : [];
    renderChannelList();
});

socket.on('room users', ({ room, users: usersInRoom }) => {
    if (!room || !Array.isArray(usersInRoom)) return;
    roomUsersMap[room] = usersInRoom;

    usersInRoom.forEach((u) => {
        if (u.id !== myUid) registerPeerKey(u.id, u.publicKey);
    });

    if (room === currentChannel) {
        renderRoomUsers(room);
    }
});
