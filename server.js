const express = require('express');
const http = require('http');
const crypto = require('crypto');
const { Server } = require('socket.io');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
    maxHttpBufferSize: 3e6 // 3 MB untuk menampung gambar maks 2 MB (Base64, juga saat terenkripsi E2EE)
});

app.use(express.static(path.join(__dirname, 'public')));

// --- KONSTANTA ---
const DEFAULT_ROOM = '#global';
const RESUME_GRACE_MS = Number(process.env.RESUME_GRACE_MS) || 120000; // Sesi terputus ditahan 2 menit agar bisa tersambung kembali
const HISTORY_LIMIT = 50;           // Jumlah pesan teks terakhir yang disimpan per channel
const MAX_PASSWORD_LEN = 50;
const MAX_IMAGE_DATAURL_LEN = 2900000;
const MAX_PM_TEXT_BYTES = 4096;     // Batas ciphertext PM teks (500 karakter UTF-8 + tag GCM)
const MAX_PM_IMAGE_BYTES = 2900000; // Batas ciphertext PM gambar
const IMAGE_DATAURL_RE = /^data:image\/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]+$/;

// Penyimpanan state di memori server.
// Memakai Object.create(null) agar kunci seperti "__proto__" dari client tidak berbahaya.
const users = Object.create(null);            // { socketId: { uid, nickname, rooms: Set<string>, publicKey, token } }
const sessions = Object.create(null);         // { token: { token, uid, nickname, publicKey, socketId, timer } }
const uidToSocket = Object.create(null);      // { uid: socketId }
const channelPasswords = Object.create(null); // { '#channel': { salt, hash } }  (hash scrypt, bukan plaintext)
const channelHistory = Object.create(null);   // { '#channel': [ { sender, text, ts } ] }
const ipConnections = Object.create(null);    // { ipAddress: jumlahKoneksi }

// --- Helper: password channel (scrypt + salt, dibandingkan timing-safe) ---
function hashPassword(password) {
    const salt = crypto.randomBytes(16);
    const hash = crypto.scryptSync(password, salt, 32, { N: 4096 });
    return { salt, hash };
}

function checkPassword(entry, password) {
    const candidate = crypto.scryptSync(password, entry.salt, 32, { N: 4096 });
    return crypto.timingSafeEqual(candidate, entry.hash);
}

// --- Helper: rate limit per socket per jenis aksi ---
function allow(socket, key, minIntervalMs) {
    socket.rateLimits = socket.rateLimits || {};
    const now = Date.now();
    if (now - (socket.rateLimits[key] || 0) < minIntervalMs) return false;
    socket.rateLimits[key] = now;
    return true;
}

// --- Helper: validasi public key ECDH P-256 dari client, lalu bersihkan ---
function sanitizePublicKey(pk) {
    if (!pk || typeof pk !== 'object') return null;
    const { kty, crv, x, y } = pk;
    if (kty !== 'EC' || crv !== 'P-256') return null;
    if (typeof x !== 'string' || typeof y !== 'string') return null;
    if (x.length > 100 || y.length > 100) return null;
    return { kty, crv, x, y };
}

// Helper: Mengambil daftar user dalam channel tertentu beserta publicKey E2EE.
function getUsersInRoom(room) {
    return Object.values(users)
        .filter((data) => data.rooms.has(room))
        .map((data) => ({
            id: data.uid,
            nickname: data.nickname,
            publicKey: data.publicKey
        }));
}

// Helper: Cek apakah nickname sudah dipakai (termasuk sesi yang sedang menunggu sambung ulang)
function isNicknameTaken(nickname) {
    return Object.values(sessions).some(
        (s) => s.nickname.toLowerCase() === nickname.toLowerCase()
    );
}

// Helper: Mengambil daftar channel aktif beserta jumlah user & status gembok
function getActiveChannels() {
    const counts = { [DEFAULT_ROOM]: 0 };
    Object.values(users).forEach((u) => {
        u.rooms.forEach((room) => {
            counts[room] = (counts[room] || 0) + 1;
        });
    });
    return Object.entries(counts).map(([name, count]) => ({
        name,
        count,
        locked: Boolean(channelPasswords[name])
    }));
}

// Helper: Hapus password & riwayat channel yang sudah kosong
function cleanupRoomIfEmpty(room) {
    if (getUsersInRoom(room).length === 0) {
        delete channelPasswords[room];
        delete channelHistory[room];
    }
}

function pushHistory(room, entry) {
    const list = channelHistory[room] || (channelHistory[room] = []);
    list.push(entry);
    if (list.length > HISTORY_LIMIT) list.shift();
}

// Helper: Membuat soal hitungan acak untuk verifikasi manusia
function generateMathChallenge(socket) {
    const num1 = Math.floor(Math.random() * 9) + 1;
    const num2 = Math.floor(Math.random() * 9) + 1;
    socket.captchaAnswer = num1 + num2;
    socket.emit('login challenge', { question: `${num1} + ${num2}` });
}

// --- Helper: siklus hidup sesi (login / putus / sambung ulang / logout) ---
function attachUser(socket, session, room = DEFAULT_ROOM) {
    users[socket.id] = {
        uid: session.uid,
        nickname: session.nickname,
        rooms: new Set([room]),
        publicKey: session.publicKey,
        token: session.token
    };
    session.socketId = socket.id;
    uidToSocket[session.uid] = socket.id;
    socket.join(room);
}

function announceJoin(room, nickname, extra = '') {
    io.to(room).emit('system message', {
        room,
        text: `* ${nickname} bergabung ke ${room}${extra}`
    });
    io.to(room).emit('room users', { room, users: getUsersInRoom(room) });
    io.emit('active channels', getActiveChannels());
}

// Lepas user dari socket-nya.
// Jika immediateExpire = true (dipakai untuk /exit & /quit), sesi langsung diakhiri tanpa grace period.
function detachSocket(socketId, immediateExpire = false) {
    const user = users[socketId];
    if (!user) return;

    const joinedRooms = Array.from(user.rooms);
    const sock = io.sockets.sockets.get(socketId);

    delete users[socketId];
    if (uidToSocket[user.uid] === socketId) delete uidToSocket[user.uid];

    if (sock) {
        joinedRooms.forEach((room) => sock.leave(room));
    }

    const session = sessions[user.token];
    if (session && session.socketId === socketId) {
        session.socketId = null;
        clearTimeout(session.timer);
        if (immediateExpire) {
            delete sessions[user.token];
            io.emit('user gone', { id: session.uid });
        } else {
            session.timer = setTimeout(() => expireSession(user.token), RESUME_GRACE_MS);
        }
    }

    joinedRooms.forEach((room) => {
        io.to(room).emit('system message', {
            room,
            text: `* ${user.nickname} keluar dari obrolan`
        });
        io.to(room).emit('room users', { room, users: getUsersInRoom(room) });
        cleanupRoomIfEmpty(room);
    });
    io.emit('active channels', getActiveChannels());
}

// Sesi benar-benar berakhir: nickname dibebaskan dan semua client diminta membuang cache kuncinya
function expireSession(token) {
    const session = sessions[token];
    if (!session || session.socketId) return;
    delete sessions[token];
    io.emit('user gone', { id: session.uid });
}

io.on('connection', (socket) => {
    // 1. Rate Limiter Koneksi per IP (maksimal 3 koneksi bersamaan)
    const forwarded = socket.handshake.headers['x-forwarded-for'];
    const clientIp = (typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : '') || socket.handshake.address;
    ipConnections[clientIp] = (ipConnections[clientIp] || 0) + 1;

    if (ipConnections[clientIp] > 3) {
        socket.emit('login challenge', { error: 'Terlalu banyak koneksi aktif dari IP kamu (maksimal 3).' });
        socket.disconnect(true);
        return;
    }

    socket.loginTime = Date.now();
    generateMathChallenge(socket);

    // 2. Login: Anti-Bot, Validasi Nickname Unik & Registrasi Public Key
    socket.on('login', ({ nickname, publicKey, captchaInput, honeypot } = {}, callback) => {
        if (typeof callback !== 'function') return;

        if (users[socket.id]) {
            return callback({ success: false, message: 'Kamu sudah login.' });
        }

        // Jebakan 1: Honeypot terisi oleh bot otomatis
        if (honeypot) {
            return callback({ success: false, message: 'Aktivitas bot terdeteksi!' });
        }

        // Jebakan 2: Submit kurang dari 1 detik sejak halaman terbuka
        if (Date.now() - socket.loginTime < 1000) {
            return callback({ success: false, message: 'Terlalu cepat! Silakan tunggu sejenak lalu coba lagi.' });
        }

        // Jebakan 3: Verifikasi jawaban hitungan acak
        if (captchaInput === '' || captchaInput === null || Number(captchaInput) !== socket.captchaAnswer) {
            generateMathChallenge(socket);
            return callback({ success: false, message: 'Jawaban verifikasi hitungan salah! Coba soal baru di atas.' });
        }

        const cleanNick = String(nickname || '').trim();
        if (!/^[a-zA-Z0-9_-]{2,20}$/.test(cleanNick)) {
            return callback({
                success: false,
                message: 'Nickname harus 2-20 karakter (hanya huruf, angka, _ atau -).'
            });
        }

        if (isNicknameTaken(cleanNick)) {
            return callback({
                success: false,
                message: `Nickname "${cleanNick}" sudah dipakai orang lain!`
            });
        }

        const cleanKey = sanitizePublicKey(publicKey);
        if (!cleanKey) {
            return callback({
                success: false,
                message: 'Kunci enkripsi gagal dibuat oleh browser.'
            });
        }

        const session = {
            token: crypto.randomBytes(16).toString('hex'),
            uid: crypto.randomBytes(8).toString('hex'),
            nickname: cleanNick,
            publicKey: cleanKey,
            socketId: null,
            timer: null
        };
        sessions[session.token] = session;
        attachUser(socket, session, DEFAULT_ROOM);

        callback({
            success: true,
            nickname: cleanNick,
            room: DEFAULT_ROOM,
            uid: session.uid,
            token: session.token,
            history: channelHistory[DEFAULT_ROOM] || []
        });

        announceJoin(DEFAULT_ROOM, cleanNick);
    });

    // 2b. Sambung ulang setelah koneksi terputus (memakai token rahasia dari login)
    socket.on('resume', (payload, callback) => {
        if (typeof callback !== 'function') return;
        if (users[socket.id]) return callback({ success: false, message: 'Kamu sudah login.' });

        const token = payload && typeof payload.token === 'string' ? payload.token : '';
        const session = sessions[token];
        if (!session) {
            return callback({ success: false, message: 'Sesi sudah berakhir. Silakan login ulang.' });
        }

        // Socket lama belum terdeteksi putus oleh server: ambil alih
        if (session.socketId && session.socketId !== socket.id) {
            const oldSocket = io.sockets.sockets.get(session.socketId);
            detachSocket(session.socketId, false);
            if (oldSocket) oldSocket.disconnect(true);
        }

        clearTimeout(session.timer);
        session.timer = null;

        attachUser(socket, session, DEFAULT_ROOM);

        callback({
            success: true,
            nickname: session.nickname,
            room: DEFAULT_ROOM,
            uid: session.uid,
            history: channelHistory[DEFAULT_ROOM] || []
        });

        announceJoin(DEFAULT_ROOM, session.nickname);
    });

    // 2c. Logout eksplisit via perintah /exit atau /quit
    socket.on('logout', (callback) => {
        const ack = typeof callback === 'function' ? callback : () => {};
        detachSocket(socket.id, true);
        socket.loginTime = Date.now();
        generateMathChallenge(socket);
        ack({ success: true });
    });

    // 3. Gabung / Buat Channel (Multi-channel: tidak keluar dari channel lain)
    socket.on('join room', (payload, callback) => {
        if (typeof callback !== 'function') return;

        const user = users[socket.id];
        if (!user) return callback({ success: false, message: 'Kamu belum login.' });

        const rawRoom = typeof payload === 'string' ? payload : payload?.room;
        const inputPass = payload && typeof payload === 'object' ? String(payload.password || '').trim() : '';

        const cleanRoom = String(rawRoom || '').trim().toLowerCase();
        if (!/^#[a-z0-9_-]{1,25}$/.test(cleanRoom)) {
            return callback({
                success: false,
                message: 'Nama channel tidak valid (gunakan #huruf-angka, maks 25 karakter).'
            });
        }

        // Jika sudah berada di channel tersebut, tidak perlu notifikasi masuk lagi
        if (user.rooms.has(cleanRoom)) {
            return callback({ success: true, room: cleanRoom, alreadyJoined: true });
        }

        // Batasi percobaan masuk channel baru (juga menghambat tebak password)
        if (!allow(socket, 'join', 1000)) {
            return callback({ success: false, message: 'Terlalu cepat bergabung ke channel. Coba lagi sebentar.' });
        }

        if (inputPass.length > MAX_PASSWORD_LEN) {
            return callback({ success: false, message: `Password maksimal ${MAX_PASSWORD_LEN} karakter.` });
        }

        const usersInTarget = getUsersInRoom(cleanRoom);
        const lock = channelPasswords[cleanRoom];

        // Validasi password jika channel sudah berpenghuni dan terkunci
        if (usersInTarget.length > 0 && lock) {
            if (!checkPassword(lock, inputPass)) {
                return callback({
                    success: false,
                    needPassword: true,
                    room: cleanRoom,
                    message: `Channel ${cleanRoom} terkunci! Password salah atau diperlukan.`
                });
            }
        } else if (usersInTarget.length === 0) {
            if (inputPass && cleanRoom !== DEFAULT_ROOM) {
                channelPasswords[cleanRoom] = hashPassword(inputPass);
            } else {
                delete channelPasswords[cleanRoom];
            }
        }

        // Tambahkan channel tanpa meninggalkan channel sebelumnya
        user.rooms.add(cleanRoom);
        socket.join(cleanRoom);

        callback({
            success: true,
            room: cleanRoom,
            history: channelHistory[cleanRoom] || []
        });

        const lockNotice = channelPasswords[cleanRoom] ? ' (Terkunci Password 🔒)' : '';
        announceJoin(cleanRoom, user.nickname, lockNotice);
    });

    // 3b. Tinggalkan Channel (Dipicu saat tombol close × di tab channel diklik)
    socket.on('leave room', (rawRoom, callback) => {
        const ack = typeof callback === 'function' ? callback : () => {};
        const user = users[socket.id];
        if (!user) return ack({ success: false, message: 'Kamu belum login.' });

        const cleanRoom = String(rawRoom || '').trim().toLowerCase();
        if (cleanRoom === DEFAULT_ROOM) {
            return ack({ success: false, message: `Channel ${DEFAULT_ROOM} tidak boleh ditinggalkan.` });
        }

        if (!user.rooms.has(cleanRoom)) {
            return ack({ success: false, message: 'Kamu tidak berada di channel tersebut.' });
        }

        socket.leave(cleanRoom);
        user.rooms.delete(cleanRoom);

        io.to(cleanRoom).emit('system message', {
            room: cleanRoom,
            text: `* ${user.nickname} meninggalkan ${cleanRoom}`
        });
        io.to(cleanRoom).emit('room users', { room: cleanRoom, users: getUsersInRoom(cleanRoom) });
        cleanupRoomIfEmpty(cleanRoom);
        io.emit('active channels', getActiveChannels());

        ack({ success: true, room: cleanRoom });
    });

    // 4. Pesan Publik di dalam Channel tertentu (dengan anti-spam rate limit + riwayat)
    socket.on('channel message', (payload) => {
        const user = users[socket.id];
        if (!user || !payload || typeof payload !== 'object') return;

        const room = String(payload.room || '').trim().toLowerCase();
        const text = payload.text;
        if (!user.rooms.has(room)) return;
        if (typeof text !== 'string' || !text.trim() || text.length > 500) return;

        if (!allow(socket, 'msg', 700)) {
            return socket.emit('system message', {
                room,
                text: '* Terlalu cepat mengirim pesan (anti-spam).'
            });
        }

        const entry = { sender: user.nickname, text: text.trim(), ts: Date.now() };
        pushHistory(room, entry);
        io.to(room).emit('channel message', { room, ...entry });
    });

    // 5. Kirim Gambar di Channel Publik (maks 2 MB, format dicek ketat, ada rate limit)
    socket.on('channel image', (payload) => {
        const user = users[socket.id];
        if (!user || !payload || typeof payload !== 'object') return;

        const room = String(payload.room || '').trim().toLowerCase();
        const imageDataUrl = payload.imageDataUrl;
        if (!user.rooms.has(room)) return;

        if (
            typeof imageDataUrl !== 'string' ||
            imageDataUrl.length > MAX_IMAGE_DATAURL_LEN ||
            !IMAGE_DATAURL_RE.test(imageDataUrl)
        ) {
            return socket.emit('system message', {
                room,
                text: '* Gagal mengirim gambar (hanya PNG, JPG, GIF atau WebP, maksimal 2 MB).'
            });
        }

        if (!allow(socket, 'image', 3000)) {
            return socket.emit('system message', {
                room,
                text: '* Terlalu cepat mengirim gambar (anti-spam).'
            });
        }

        io.to(room).emit('channel image', {
            room,
            sender: user.nickname,
            imageDataUrl
        });
    });

    // Penerusan ciphertext E2EE untuk PM teks maupun gambar.
    function relayPrivate(eventName, payload, callback, { maxBytes, minIntervalMs, rateKey }) {
        const ack = typeof callback === 'function' ? callback : () => {};
        const sender = users[socket.id];
        if (!sender || !payload || typeof payload.targetId !== 'string') {
            return ack({ success: false, message: 'Permintaan tidak valid.' });
        }

        const { targetId, ciphertext, iv } = payload;
        if (
            !Buffer.isBuffer(ciphertext) ||
            !Buffer.isBuffer(iv) ||
            iv.length !== 12 ||
            ciphertext.length < 16 ||
            ciphertext.length > maxBytes
        ) {
            return ack({ success: false, message: 'Format pesan tidak valid atau terlalu besar.' });
        }

        if (!allow(socket, rateKey, minIntervalMs)) {
            return ack({ success: false, message: 'Terlalu cepat mengirim (anti-spam).' });
        }

        const targetSocketId = uidToSocket[targetId];
        if (!targetSocketId || !users[targetSocketId]) {
            return ack({ success: false, offline: true, message: 'User sedang offline atau terputus.' });
        }

        io.to(targetSocketId).emit(eventName, {
            fromId: sender.uid,
            fromNick: sender.nickname,
            fromPublicKey: sender.publicKey,
            ciphertext,
            iv
        });
        ack({ success: true });
    }

    // 6. Private Chat 1-on-1 (Meneruskan ciphertext E2EE)
    socket.on('private message', (payload, callback) => {
        relayPrivate('private message', payload, callback, {
            maxBytes: MAX_PM_TEXT_BYTES,
            minIntervalMs: 400,
            rateKey: 'pm'
        });
    });

    // 7. Kirim Gambar di Private Chat (Terenkripsi E2EE)
    socket.on('private image', (payload, callback) => {
        relayPrivate('private image', payload, callback, {
            maxBytes: MAX_PM_IMAGE_BYTES,
            minIntervalMs: 3000,
            rateKey: 'pm-image'
        });
    });

    // 8. Ganti Nickname via perintah /nick NamaBaru
    socket.on('change nick', (newNick, callback) => {
        const user = users[socket.id];
        if (!user || typeof callback !== 'function') return;

        const cleanNick = String(newNick || '').trim();
        if (!/^[a-zA-Z0-9_-]{2,20}$/.test(cleanNick)) {
            return callback({
                success: false,
                message: 'Nickname harus 2-20 karakter (hanya huruf, angka, _ atau -).'
            });
        }

        if (cleanNick.toLowerCase() === user.nickname.toLowerCase()) {
            return callback({ success: false, message: 'Kamu sudah memakai nickname tersebut.' });
        }

        if (isNicknameTaken(cleanNick)) {
            return callback({
                success: false,
                message: `Nickname "${cleanNick}" sudah dipakai orang lain!`
            });
        }

        const oldNick = user.nickname;
        user.nickname = cleanNick;
        if (sessions[user.token]) sessions[user.token].nickname = cleanNick;

        callback({ success: true, newNick: cleanNick });

        // Umumkan pergantian nama ke semua channel yang sedang diikuti user
        user.rooms.forEach((room) => {
            io.to(room).emit('system message', {
                room,
                text: `* ${oldNick} berganti nama menjadi ${cleanNick}`
            });
            io.to(room).emit('room users', { room, users: getUsersInRoom(room) });
        });
        io.emit('user renamed', { id: user.uid, newNick: cleanNick });
    });

    // 9. User Terputus / Tutup Browser (sesi ditahan sementara agar bisa sambung ulang)
    socket.on('disconnect', () => {
        if (ipConnections[clientIp]) {
            ipConnections[clientIp]--;
            if (ipConnections[clientIp] <= 0) delete ipConnections[clientIp];
        }
        detachSocket(socket.id, false);
    });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, '0.0.0.0', () => {
    console.log(`Server AnOnim aktif di port ${PORT}`);
});
