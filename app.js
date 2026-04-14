// ============================================
// SECURE CLOUD STORAGE PRO
// Complete Enterprise Security System with REAL EMAIL 2FA
// Features: AES-256 | Real Email 2FA | Key Sharing | Time Tokens
// ============================================

// ==================== EMAILJS CONFIGURATION ====================
// !!! IMPORTANT: REPLACE THESE WITH YOUR EMAILJS CREDENTIALS !!!
const EMAILJS_CONFIG = {
    SERVICE_ID: "service_5u3yacu",           // 2FA Email Service
    TEMPLATE_ID: "template_fz7pdvs",         // 2FA Email Template
    SHARE_SERVICE_ID: "service_5u3yacu",     // File Sharing Email Service (same account)
    SHARE_TEMPLATE_ID: "template_i5mzayn",   // File Share Email Template
    PUBLIC_KEY: "ZC4AaX3g0X13L8d4s"            // EmailJS Public Key
};

// Email tracking counter
let emailSentCount = 0;

// ==================== STORAGE KEYS ====================
const STORAGE_KEYS = {
    USERS: 'securecloud_pro_users',
    FILES: 'securecloud_pro_files',
    LOGS: 'securecloud_pro_logs',
    SHARED_LINKS: 'securecloud_pro_shares',
    BACKUPS: 'securecloud_pro_backups',
    THREATS: 'securecloud_pro_threats',
    KEY_SHARES: 'securecloud_key_shares',
    EMAIL_COUNT: 'securecloud_email_count'
};

// Current Session
let currentUser = null;
let pendingMFASession = null;
let currentLogFilter = 'all';
let tokenTimerInterval = null;
let countdownInterval = null;

// ==================== 2FA & TIME TOKENS CONSTANTS ====================
const SECRET_KEY = "SecureCloud_Secret_Key_2024_@#!";
const TIME_STEP = 60; // 60 seconds token validity
let currentTimeToken = null;

// ==================== INITIALIZATION ====================
document.addEventListener('DOMContentLoaded', function () {
    initializeStorage();
    setupFileUpload();
    checkAutoLogin();
    detectLocation();
    startIntrusionMonitoring();
    startTimeTokenRefresh();
    loadEmailCount();
    handleShareLink(); // Check if opened via a share link

    setInterval(() => {
        if (currentUser) {
            updateSharedKeysCount();
            loadKeyShares();
        }
    }, 10000);
});

// ==================== SHARE LINK HANDLER ====================
function handleShareLink() {
    const urlParams = new URLSearchParams(window.location.search);
    const shareId = urlParams.get('share');
    const token = urlParams.get('token');

    if (!shareId || !token) return; // Not a share link

    // Clean the URL so it doesn't keep triggering
    window.history.replaceState({}, document.title, window.location.pathname);

    // Search for the share across all users
    const shares = JSON.parse(localStorage.getItem(STORAGE_KEYS.SHARED_LINKS) || '{}');
    let foundShare = null;
    let shareOwnerId = null;

    for (let userId in shares) {
        const userShares = shares[userId];
        const match = userShares.find(s => s.id === shareId);
        if (match) {
            foundShare = match;
            shareOwnerId = match.userId || userId;
            break;
        }
    }

    if (!foundShare) {
        Swal.fire({
            title: '❌ Share Link Invalid',
            html: '<p>This share link does not exist or has been revoked.</p>',
            icon: 'error',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#ff4757'
        });
        return;
    }

    // Check expiry
    if (new Date(foundShare.expiresAt) < new Date()) {
        Swal.fire({
            title: '⏰ Share Link Expired',
            html: `<p>This share link expired on <strong>${new Date(foundShare.expiresAt).toLocaleString()}</strong></p>`,
            icon: 'warning',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#ffa502'
        });
        return;
    }

    // Verify token
    if (foundShare.timeToken !== token) {
        Swal.fire({
            title: '🔒 Invalid Token',
            html: '<p>The security token is invalid. This link may have been tampered with.</p>',
            icon: 'error',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#ff4757'
        });
        addLog('SHARE_INVALID_TOKEN', `Invalid token used for share: ${shareId}`, 'high');
        return;
    }

    // Find the file
    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES) || '{}');
    const ownerFiles = allFiles[shareOwnerId] || [];
    const file = ownerFiles.find(f => f.id === foundShare.fileId);

    if (!file) {
        Swal.fire({
            title: '❌ File Not Found',
            html: '<p>The shared file has been deleted or is no longer available.</p>',
            icon: 'error',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#ff4757'
        });
        return;
    }

    // Increment access count
    foundShare.accessCount = (foundShare.accessCount || 0) + 1;
    localStorage.setItem(STORAGE_KEYS.SHARED_LINKS, JSON.stringify(shares));

    // Auto-decrypt and download
    try {
        Swal.fire({
            title: '🔐 Securely Decrypting...',
            html: `Downloading: <strong>${escapeHtml(file.name)}</strong>...`,
            allowOutsideClick: false,
            background: '#0a0e1a',
            color: '#fff',
            didOpen: () => {
                Swal.showLoading();
            },
            timer: 2000,
            showConfirmButton: false
        });

        // Decrypt the file
        const decryptedData = decryptFile(file.encryptedData, file.encryptionKey);

        // Trigger download
        const a = document.createElement('a');
        a.href = decryptedData;
        a.download = file.name;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);

        addLog('SHARE_DOWNLOAD', `Shared file downloaded automatically: ${file.name} (Share ID: ${shareId})`, 'medium');
        
        showNotification(`✅ "${file.name}" decrypted and downloaded!`, 'success');

    } catch (error) {
        console.error('Share auto-download error:', error);
        Swal.fire({
            title: '❌ Decryption Failed',
            html: '<p>Could not decrypt the file. It may have been corrupted.</p>',
            icon: 'error',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#ff4757'
        });
    }
}

function initializeStorage() {
    if (!localStorage.getItem(STORAGE_KEYS.USERS)) {
        const defaultUsers = [
            {
                id: '1',
                username: 'admin',
                password: hashPassword('Admin@123'),
                email: 'admin@securecloud.com',
                role: 'admin',
                mfaEnabled: true,
                createdAt: new Date().toISOString(),
                lastLogin: null,
                lastLocation: null,
                loginLocation: []
            },
            {
                id: '2',
                username: 'demo',
                password: hashPassword('demo123'),
                email: 'demo@securecloud.com',
                role: 'user',
                mfaEnabled: true,
                createdAt: new Date().toISOString(),
                lastLogin: null,
                lastLocation: null,
                loginLocation: []
            }
        ];
        localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(defaultUsers));
    }

    if (!localStorage.getItem(STORAGE_KEYS.FILES)) {
        localStorage.setItem(STORAGE_KEYS.FILES, JSON.stringify({}));
    }

    if (!localStorage.getItem(STORAGE_KEYS.LOGS)) {
        localStorage.setItem(STORAGE_KEYS.LOGS, JSON.stringify([]));
    }

    if (!localStorage.getItem(STORAGE_KEYS.SHARED_LINKS)) {
        localStorage.setItem(STORAGE_KEYS.SHARED_LINKS, JSON.stringify({}));
    }

    if (!localStorage.getItem(STORAGE_KEYS.BACKUPS)) {
        localStorage.setItem(STORAGE_KEYS.BACKUPS, JSON.stringify({}));
    }

    if (!localStorage.getItem(STORAGE_KEYS.THREATS)) {
        localStorage.setItem(STORAGE_KEYS.THREATS, JSON.stringify([]));
    }

    if (!localStorage.getItem(STORAGE_KEYS.KEY_SHARES)) {
        localStorage.setItem(STORAGE_KEYS.KEY_SHARES, JSON.stringify({ sent: {}, received: {} }));
    }

    if (!localStorage.getItem(STORAGE_KEYS.EMAIL_COUNT)) {
        localStorage.setItem(STORAGE_KEYS.EMAIL_COUNT, '0');
    }
}

function loadEmailCount() {
    emailSentCount = parseInt(localStorage.getItem(STORAGE_KEYS.EMAIL_COUNT) || '0');
    const emailsSentElem = document.getElementById('emailsSent');
    if (emailsSentElem) emailsSentElem.textContent = emailSentCount;
}

function incrementEmailCount() {
    emailSentCount++;
    localStorage.setItem(STORAGE_KEYS.EMAIL_COUNT, emailSentCount.toString());
    const emailsSentElem = document.getElementById('emailsSent');
    if (emailsSentElem) emailsSentElem.textContent = emailSentCount;
}

function hashPassword(password) {
    let hash = 0;
    for (let i = 0; i < password.length; i++) {
        hash = ((hash << 5) - hash) + password.charCodeAt(i);
        hash |= 0;
    }
    return btoa(password + '_secure_salt_2024_' + hash);
}

function verifyPassword(input, stored) {
    return hashPassword(input) === stored;
}

// ==================== RANDOM OTP GENERATION FOR 2FA ====================
function generateRandomOTP() {
    return Math.floor(100000 + Math.random() * 900000).toString();
}

function generateTimeBasedToken(secret = SECRET_KEY) {
    const timestamp = Math.floor(Date.now() / 1000);
    const timeCounter = Math.floor(timestamp / TIME_STEP);
    const hmac = CryptoJS.HmacSHA256(timeCounter.toString(), secret);
    const token = hmac.toString(CryptoJS.enc.Hex).substring(0, 8).toUpperCase();

    return {
        token: token,
        timestamp: timestamp,
        expiresAt: timestamp + TIME_STEP,
        validFor: TIME_STEP
    };
}

function verifyTimeToken(inputToken, secret = SECRET_KEY) {
    const currentTimestamp = Math.floor(Date.now() / 1000);
    const currentTimeCounter = Math.floor(currentTimestamp / TIME_STEP);

    for (let offset = -1; offset <= 1; offset++) {
        const timeCounter = currentTimeCounter + offset;
        const hmac = CryptoJS.HmacSHA256(timeCounter.toString(), secret);
        const expectedToken = hmac.toString(CryptoJS.enc.Hex).substring(0, 8).toUpperCase();

        if (inputToken === expectedToken) {
            return true;
        }
    }
    return false;
}

// ==================== REAL EMAIL SENDING WITH EMAILJS ====================
async function send2FAEmail(email, otp, username) {
    // Show sending animation
    const sendButton = document.querySelector('.btn-primary');
    if (sendButton) {
        sendButton.classList.add('email-sending');
        sendButton.disabled = true;
    }

    try {
        // Check if EmailJS is configured
        if (EMAILJS_CONFIG.SERVICE_ID === "YOUR_SERVICE_ID_HERE" ||
            EMAILJS_CONFIG.PUBLIC_KEY === "YOUR_PUBLIC_KEY_HERE") {
            throw new Error('EmailJS not configured. Please add your credentials.');
        }

        // Send real email using EmailJS
        const templateParams = {
            to_email: email,
            to_name: username,
            otp_code: otp,
            expiry_time: '60 seconds',
            app_name: 'SecureCloud Pro',
            login_time: new Date().toLocaleString(),
            security_note: 'If you didn\'t request this code, please ignore this email.',
            // Adding standard names just in case default templates are used
            message: otp,
            from_name: 'Secure Cloud Storage'
        };

        const response = await emailjs.send(
            EMAILJS_CONFIG.SERVICE_ID,
            EMAILJS_CONFIG.TEMPLATE_ID,
            templateParams,
            EMAILJS_CONFIG.PUBLIC_KEY
        );

        console.log('Email sent successfully:', response);
        incrementEmailCount();

        return { success: true, message: 'Email sent successfully' };

    } catch (error) {
        console.error('Email sending failed:', error);

        // Fallback: Show OTP in modal if email fails
        Swal.fire({
            title: '📧 Email Delivery Failed',
            html: `
                <div style="text-align: center;">
                    <i class="fas fa-exclamation-triangle" style="font-size: 48px; color: #ffa502;"></i>
                    <p style="margin-top: 15px;">Could not send email to <strong>${email}</strong></p>
                    <p>Your 2FA code is:</p>
                    <h1 style="font-size: 48px; letter-spacing: 5px; background: linear-gradient(135deg, #00d4ff, #6c63ff); -webkit-background-clip: text; -webkit-text-fill-color: transparent;">${otp}</h1>
                    <p style="font-size: 12px; color: #a0a0a0;">Please enter this code manually</p>
                </div>
            `,
            icon: 'warning',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#00d4ff'
        });

        return { success: false, message: 'Email failed, OTP displayed on screen' };

    } finally {
        if (sendButton) {
            sendButton.classList.remove('email-sending');
            sendButton.disabled = false;
        }
    }
}

// ==================== SEND FILE SHARE EMAIL WITH EMAILJS ====================
async function sendFileShareEmail(recipientEmail, fileName, shareLink, expiryText, clickableLink = '') {
    try {
        if (EMAILJS_CONFIG.SHARE_SERVICE_ID === "YOUR_SERVICE_ID_HERE" ||
            EMAILJS_CONFIG.PUBLIC_KEY === "YOUR_PUBLIC_KEY_HERE") {
            throw new Error('EmailJS not configured. Please add your credentials.');
        }

        const templateParams = {
            to_email: recipientEmail,
            file_name: fileName,
            file_link: shareLink,
            clickable_link: clickableLink || shareLink, // Provide both raw and HTML link
            expiry: expiryText,
            from_name: 'Secure Cloud Storage'
        };

        const response = await emailjs.send(
            EMAILJS_CONFIG.SHARE_SERVICE_ID,
            EMAILJS_CONFIG.SHARE_TEMPLATE_ID,
            templateParams,
            EMAILJS_CONFIG.PUBLIC_KEY
        );

        console.log('File share email sent successfully:', response);
        incrementEmailCount();

        return { success: true, message: 'Email sent successfully' };

    } catch (error) {
        console.error('File share email failed:', error);
        return { success: false, message: error.message || 'Email sending failed' };
    }
}

async function send2FACode(userEmail, username) {
    const timestamp = Date.now();
    const otp = generateRandomOTP();
    const timeToken = generateTimeBasedToken();

    sessionStorage.setItem('pending2FA', JSON.stringify({
        otp: otp,
        timestamp: timestamp,
        timeToken: timeToken.token,
        expiresAt: timestamp + TIME_STEP * 1000,
        email: userEmail
    }));

    startTokenTimer();

    // Send real email
    const result = await send2FAEmail(userEmail, otp, username);

    if (result.success) {
        Swal.fire({
            title: '📧 2FA Code Sent!',
            html: `
                <div style="text-align: center;">
                    <i class="fas fa-envelope" style="font-size: 48px; color: #2ed573;"></i>
                    <p style="margin-top: 15px;">A 6-digit verification code has been sent to:</p>
                    <p><strong>${userEmail}</strong></p>
                    <p style="margin-top: 10px;">Please check your inbox (and spam folder).</p>
                    <p style="font-size: 12px; color: #a0a0a0;">Code expires in 60 seconds</p>
                </div>
            `,
            icon: 'success',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#00d4ff',
            timer: 5000,
            timerProgressBar: true
        });

        addLog('2FA_SENT', `2FA code sent to ${userEmail}`, 'low');
        showNotification(`📧 2FA code sent to ${userEmail}`, 'success');

    } else {
        addLog('2FA_FAILED_EMAIL', `Failed to send 2FA email to ${userEmail}`, 'medium');
    }

    return otp;
}

function verify2FACode(inputCode) {
    const pending2FA = JSON.parse(sessionStorage.getItem('pending2FA'));

    if (!pending2FA) {
        return { valid: false, message: 'No 2FA session found' };
    }

    if (Date.now() > pending2FA.expiresAt) {
        sessionStorage.removeItem('pending2FA');
        return { valid: false, message: '2FA code expired! Please request a new code.' };
    }

    if (inputCode === pending2FA.otp) {
        sessionStorage.removeItem('pending2FA');
        return { valid: true, message: 'Verified' };
    }

    return { valid: false, message: 'Invalid 2FA code' };
}

function startTokenTimer() {
    if (tokenTimerInterval) clearInterval(tokenTimerInterval);

    const timerElement = document.getElementById('tokenTimer');
    if (!timerElement) return;

    let timeLeft = 60;
    timerElement.textContent = timeLeft;

    tokenTimerInterval = setInterval(() => {
        timeLeft--;
        timerElement.textContent = timeLeft;

        if (timeLeft <= 0) {
            clearInterval(tokenTimerInterval);
            timerElement.textContent = 'Expired';
            sessionStorage.removeItem('pending2FA');
        }
    }, 1000);
}

// ==================== PASSWORD STRENGTH ====================
function checkPasswordStrength(password) {
    let strength = 0;
    if (password.length >= 8) strength++;
    if (password.match(/[a-z]/)) strength++;
    if (password.match(/[A-Z]/)) strength++;
    if (password.match(/[0-9]/)) strength++;
    if (password.match(/[^a-zA-Z0-9]/)) strength++;

    if (strength <= 2) return { level: 'weak', text: 'Weak Password', color: '#ff4757' };
    if (strength <= 3) return { level: 'medium', text: 'Medium Password', color: '#ffa502' };
    return { level: 'strong', text: 'Strong Password', color: '#2ed573' };
}

document.addEventListener('DOMContentLoaded', function () {
    const passwordInput = document.getElementById('regPassword');
    if (passwordInput) {
        passwordInput.addEventListener('input', function () {
            const strength = checkPasswordStrength(this.value);
            const strengthDiv = document.getElementById('passwordStrength');
            if (strengthDiv) {
                strengthDiv.innerHTML = `<span style="color: ${strength.color}">🔐 ${strength.text}</span>`;
            }
        });
    }
});

// ==================== LOCATION DETECTION ====================
async function detectLocation() {
    try {
        const response = await fetch('https://ipapi.co/json/');
        const data = await response.json();
        const location = `${data.city || 'Unknown'}, ${data.country_name || 'Unknown'}`;
        const locationElement = document.getElementById('userLocation');
        if (locationElement) {
            locationElement.innerHTML = `<i class="fas fa-map-marker-alt"></i> ${location}`;
        }
        return location;
    } catch (error) {
        const locationElement = document.getElementById('userLocation');
        if (locationElement) {
            locationElement.innerHTML = `<i class="fas fa-map-marker-alt"></i> Unknown Location`;
        }
        return 'Unknown';
    }
}

// ==================== AUTHENTICATION WITH REAL EMAIL 2FA ====================
let failedLoginAttempts = 0;

async function login() {
    const username = document.getElementById('loginUsername').value.trim();
    const password = document.getElementById('loginPassword').value;
    const mfaCode = document.getElementById('mfaCode')?.value;
    const timeToken = document.getElementById('timeToken')?.value;
    const errorDiv = document.getElementById('loginError');

    if (!username || !password) {
        errorDiv.textContent = '❌ Please enter username and password';
        return;
    }

    const users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS));
    const user = users.find(u => u.username === username);

    if (!user || !verifyPassword(password, user.password)) {
        failedLoginAttempts++;
        addLog('LOGIN_FAILED', `Failed login attempt for ${username}`, 'high');

        if (failedLoginAttempts >= 3) {
            addThreatAlert('Brute Force Attack Detected', `Multiple failed login attempts for ${username}`, 'critical');
            showNotification('⚠️ Security Alert: Multiple failed login attempts detected!', 'error');
        }

        errorDiv.textContent = '❌ Invalid username or password';
        return;
    }

    const pending2FA = sessionStorage.getItem('pending2FA');

    // If 2FA is enabled and no active 2FA session exists, send a new code
    if (!pending2FA && user.mfaEnabled) {
        await send2FACode(user.email, user.username);
        document.getElementById('mfaSection').style.display = 'block';
        document.getElementById('timeTokenSection').style.display = 'block';
        // Clear any old values in the input fields
        document.getElementById('mfaCode').value = '';
        const timeTokenInput = document.getElementById('timeToken');
        if (timeTokenInput) timeTokenInput.value = '';
        errorDiv.textContent = '🔐 Enter the 6-digit code sent to your email';
        return;
    }

    // Verify 2FA code if session exists and user entered a code
    if (user.mfaEnabled && mfaCode) {
        const verification = verify2FACode(mfaCode);
        if (!verification.valid) {
            // If session expired, resend a new code
            if (verification.message.includes('expired') || verification.message.includes('No 2FA session')) {
                await send2FACode(user.email, user.username);
                document.getElementById('mfaCode').value = '';
                errorDiv.textContent = '🔐 Code expired! A new code has been sent to your email.';
            } else {
                errorDiv.textContent = verification.message;
            }
            addLog('2FA_FAILED', `Invalid 2FA for ${username}`, 'medium');
            return;
        }
    } else if (user.mfaEnabled && !mfaCode) {
        errorDiv.textContent = '🔐 Please enter the 6-digit 2FA code';
        return;
    }

    if (timeToken) {
        const tokenValid = verifyTimeToken(timeToken);
        if (!tokenValid) {
            errorDiv.textContent = '❌ Invalid or expired time token';
            addLog('TIME_TOKEN_FAILED', `Invalid time token for ${username}`, 'high');
            addThreatAlert('Invalid Token Attempt', `Invalid time token for ${username}`, 'medium');
            return;
        }
    }

    failedLoginAttempts = 0;
    const location = await detectLocation();

    user.lastLogin = new Date().toISOString();
    user.lastLocation = location;
    user.loginLocation = user.loginLocation || [];
    user.loginLocation.push({ time: new Date().toISOString(), location: location });
    localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(users));

    currentUser = { id: user.id, username: user.username, role: user.role, email: user.email };
    sessionStorage.setItem('currentUser', JSON.stringify(currentUser));

    addLog('LOGIN_SUCCESS', `User ${username} logged in from ${location} with Email 2FA`, 'low');
    showNotification(`✅ Welcome back, ${username}! 2FA verified.`, 'success');

    document.getElementById('mfaSection').style.display = 'none';
    document.getElementById('timeTokenSection').style.display = 'none';
    sessionStorage.removeItem('pending2FA');

    showDashboard();
}

function register() {
    const username = document.getElementById('regUsername').value.trim();
    const password = document.getElementById('regPassword').value;
    const confirm = document.getElementById('regConfirmPassword').value;
    const email = document.getElementById('regEmail').value;
    const enable2FA = document.getElementById('enable2FA')?.checked || true;
    const errorDiv = document.getElementById('regError');

    if (!username || !password || !confirm || !email) {
        errorDiv.textContent = '❌ Please fill all fields';
        return;
    }

    if (password !== confirm) {
        errorDiv.textContent = '❌ Passwords do not match';
        return;
    }

    const strength = checkPasswordStrength(password);
    if (strength.level === 'weak') {
        errorDiv.textContent = '❌ Password too weak! Use at least 8 chars with uppercase, lowercase, numbers, and special characters';
        return;
    }

    if (username.length < 3) {
        errorDiv.textContent = '❌ Username must be at least 3 characters';
        return;
    }

    if (!email.includes('@')) {
        errorDiv.textContent = '❌ Invalid email address';
        return;
    }

    const users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS));

    if (users.find(u => u.username === username)) {
        errorDiv.textContent = '❌ Username already exists';
        return;
    }

    if (users.find(u => u.email === email)) {
        errorDiv.textContent = '❌ Email already registered';
        return;
    }

    const newUser = {
        id: Date.now().toString(),
        username: username,
        password: hashPassword(password),
        email: email,
        role: 'user',
        mfaEnabled: enable2FA,
        createdAt: new Date().toISOString(),
        lastLogin: null,
        lastLocation: null,
        loginLocation: []
    };

    users.push(newUser);
    localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(users));

    addLog('USER_REGISTERED', `New user ${username} registered with 2FA: ${enable2FA}`, 'low');

    Swal.fire({
        title: '✅ Registration Successful!',
        html: `
            <div style="text-align: center;">
                <i class="fas fa-check-circle" style="font-size: 48px; color: #2ed573;"></i>
                <p style="margin-top: 15px;">Account created for <strong>${username}</strong></p>
                <p>2FA will send codes to: <strong>${email}</strong></p>
                <p style="font-size: 12px; color: #a0a0a0;">Please login to continue</p>
            </div>
        `,
        icon: 'success',
        background: '#0a0e1a',
        color: '#fff',
        confirmButtonColor: '#00d4ff'
    });

    showLogin();
}

function logout() {
    if (currentUser) {
        addLog('LOGOUT', `User ${currentUser.username} logged out`, 'low');
    }
    currentUser = null;
    sessionStorage.removeItem('currentUser');
    document.getElementById('loginUsername').value = '';
    document.getElementById('loginPassword').value = '';
    document.getElementById('mfaSection').style.display = 'none';
    document.getElementById('timeTokenSection').style.display = 'none';
    showLogin();
}

function checkAutoLogin() {
    const savedUser = sessionStorage.getItem('currentUser');
    if (savedUser) {
        currentUser = JSON.parse(savedUser);
        showDashboard();
    } else {
        showLogin();
    }
}

// ==================== SCREEN MANAGEMENT ====================
function showLogin() {
    document.getElementById('loginScreen').classList.add('active');
    document.getElementById('registerScreen').classList.remove('active');
    document.getElementById('dashboardScreen').classList.remove('active');
    clearErrors();
}

function showRegister() {
    document.getElementById('loginScreen').classList.remove('active');
    document.getElementById('registerScreen').classList.add('active');
    document.getElementById('dashboardScreen').classList.remove('active');
    clearErrors();
}

function showDashboard() {
    document.getElementById('loginScreen').classList.remove('active');
    document.getElementById('registerScreen').classList.remove('active');
    document.getElementById('dashboardScreen').classList.add('active');

    document.getElementById('currentUser').textContent = currentUser.username;

    if (currentUser.role === 'admin') {
        document.getElementById('adminTabBtn').style.display = 'flex';
    }

    loadUserFiles();
    loadActivityLogs();
    loadIntrusionStats();
    loadSharedLinks();
    loadBackups();
    loadKeyShares();
    updateSharedKeysCount();
    loadEmailCount();

    if (currentUser.role === 'admin') {
        loadAdminPanel();
    }

    regenerateTimeToken();
}

function switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach(btn => btn.classList.remove('active'));
    if (event && event.target) {
        event.target.classList.add('active');
    }

    document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));
    document.getElementById(`${tabName}Tab`).classList.add('active');

    if (tabName === 'logs') loadActivityLogs();
    if (tabName === 'security') loadIntrusionStats();
    if (tabName === 'sharing') loadSharedLinks();
    if (tabName === 'backup') loadBackups();
    if (tabName === 'keysharing') loadKeyShares();
    if (tabName === 'admin' && currentUser.role === 'admin') loadAdminPanel();
}

function clearErrors() {
    document.querySelectorAll('.error-message').forEach(el => el.textContent = '');
}

// ==================== ACTIVITY LOGS ====================
function addLog(action, details, severity = 'low') {
    const logs = JSON.parse(localStorage.getItem(STORAGE_KEYS.LOGS));
    const newLog = {
        id: Date.now().toString(),
        timestamp: new Date().toISOString(),
        user: currentUser?.username || 'system',
        action: action,
        details: details,
        severity: severity,
        location: document.getElementById('userLocation')?.innerText || 'Unknown'
    };
    logs.unshift(newLog);
    if (logs.length > 500) logs.pop();
    localStorage.setItem(STORAGE_KEYS.LOGS, JSON.stringify(logs));
}

function loadActivityLogs() {
    const logs = JSON.parse(localStorage.getItem(STORAGE_KEYS.LOGS));
    const filteredLogs = currentLogFilter === 'all'
        ? logs
        : logs.filter(log => log.action.toLowerCase().includes(currentLogFilter) ||
            (currentLogFilter === 'failed' && log.severity === 'high'));

    const logsList = document.getElementById('logsList');
    if (!logsList) return;

    if (filteredLogs.length === 0) {
        logsList.innerHTML = '<div class="empty-state"><i class="fas fa-history"></i><p>No logs found</p></div>';
        return;
    }

    logsList.innerHTML = filteredLogs.slice(0, 100).map(log => `
        <div class="log-item">
            <div class="log-info">
                <i class="fas ${getLogIcon(log.action)}"></i>
                <div>
                    <strong>${escapeHtml(log.action)}</strong>
                    <p>${escapeHtml(log.details)}</p>
                    <small>${formatDate(log.timestamp)} • ${log.location} • ${log.user}</small>
                </div>
            </div>
            <span class="severity-${log.severity}">${log.severity.toUpperCase()}</span>
        </div>
    `).join('');
}

function filterLogs(type) {
    currentLogFilter = type;
    document.querySelectorAll('.filter-btn').forEach(btn => btn.classList.remove('active'));
    if (event && event.target) event.target.classList.add('active');
    loadActivityLogs();
}

function exportLogs() {
    const logs = JSON.parse(localStorage.getItem(STORAGE_KEYS.LOGS));
    const logText = logs.map(log =>
        `[${log.timestamp}] ${log.action}: ${log.details} (${log.user}) - ${log.location}`
    ).join('\n');

    const blob = new Blob([logText], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `activity_logs_${new Date().toISOString().split('T')[0]}.txt`;
    a.click();
    URL.revokeObjectURL(a.href);
    showNotification('Logs exported successfully!', 'success');
}

function getLogIcon(action) {
    if (action.includes('LOGIN')) return 'fa-sign-in-alt';
    if (action.includes('UPLOAD')) return 'fa-upload';
    if (action.includes('DOWNLOAD')) return 'fa-download';
    if (action.includes('SHARE')) return 'fa-share-alt';
    if (action.includes('KEY')) return 'fa-key';
    if (action.includes('EMAIL')) return 'fa-envelope';
    if (action.includes('FAILED')) return 'fa-exclamation-triangle';
    return 'fa-history';
}

// ==================== INTRUSION DETECTION ====================
function addThreatAlert(title, description, severity) {
    const threats = JSON.parse(localStorage.getItem(STORAGE_KEYS.THREATS));
    const newThreat = {
        id: Date.now().toString(),
        timestamp: new Date().toISOString(),
        title: title,
        description: description,
        severity: severity
    };
    threats.unshift(newThreat);
    if (threats.length > 100) threats.pop();
    localStorage.setItem(STORAGE_KEYS.THREATS, JSON.stringify(threats));
}

function loadIntrusionStats() {
    const threats = JSON.parse(localStorage.getItem(STORAGE_KEYS.THREATS));
    const logs = JSON.parse(localStorage.getItem(STORAGE_KEYS.LOGS));

    const failedAttempts = logs.filter(l => l.action === 'LOGIN_FAILED').length;
    const suspiciousLocations = threats.filter(t => t.title === 'Suspicious Login Location').length;
    const invalidTokens = threats.filter(t => t.title === 'Invalid Token Attempt').length;

    const failedElem = document.getElementById('failedAttempts');
    const suspiciousElem = document.getElementById('suspiciousLocations');
    const invalidElem = document.getElementById('invalidTokens');

    if (failedElem) failedElem.textContent = failedAttempts;
    if (suspiciousElem) suspiciousElem.textContent = suspiciousLocations;
    if (invalidElem) invalidElem.textContent = invalidTokens;

    const threatAlerts = document.getElementById('threatAlerts');
    if (threatAlerts) {
        if (threats.length === 0) {
            threatAlerts.innerHTML = '<div class="empty-state"><i class="fas fa-shield-alt"></i><p>No threats detected</p></div>';
        } else {
            threatAlerts.innerHTML = threats.slice(0, 10).map(threat => `
                <div class="threat-alert">
                    <strong>⚠️ ${escapeHtml(threat.title)}</strong>
                    <p>${escapeHtml(threat.description)}</p>
                    <small>${formatDate(threat.timestamp)}</small>
                </div>
            `).join('');
        }
    }
}

function startIntrusionMonitoring() {
    setInterval(() => {
        const hour = new Date().getHours();
        if (hour >= 0 && hour <= 5 && currentUser) {
            addThreatAlert('Unusual Time Access', `Access at ${new Date().toLocaleTimeString()}`, 'medium');
            addLog('UNUSUAL_TIME', `Access at unusual hour: ${hour}:00`, 'medium');
        }
    }, 3600000);
}

// ==================== TIME TOKEN MANAGEMENT ====================
function regenerateTimeToken() {
    const newToken = generateTimeBasedToken();
    currentTimeToken = newToken;

    const tokenElement = document.getElementById('currentTimeToken');
    const validityElement = document.getElementById('tokenValidity');
    const displayElement = document.getElementById('currentTimeTokenDisplay');
    const countdownElement = document.getElementById('tokenCountdown');

    if (tokenElement) tokenElement.textContent = newToken.token;
    if (validityElement) validityElement.textContent = newToken.validFor;
    if (displayElement) displayElement.textContent = newToken.token;

    if (countdownElement) {
        let timeLeft = 60;
        if (countdownInterval) clearInterval(countdownInterval);

        countdownInterval = setInterval(() => {
            timeLeft--;
            if (countdownElement) countdownElement.textContent = timeLeft;
            if (timeLeft <= 0) {
                clearInterval(countdownInterval);
                regenerateTimeToken();
            }
        }, 1000);
    }

    addLog('TOKEN_REGENERATED', 'New time-based token generated', 'low');
}

function startTimeTokenRefresh() {
    regenerateTimeToken();
    setInterval(() => {
        if (currentUser) {
            regenerateTimeToken();
        }
    }, 60000);
}

// ==================== KEY SHARING ====================
function generateSharedKey() {
    const recipient = document.getElementById('shareWithUser').value.trim();
    const expiryHours = parseInt(document.getElementById('keyExpiry').value);

    if (!recipient) {
        showNotification('Please enter recipient username', 'error');
        return;
    }

    if (recipient === currentUser.username) {
        showNotification('Cannot share key with yourself', 'error');
        return;
    }

    const users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS));
    const recipientUser = users.find(u => u.username === recipient);

    if (!recipientUser) {
        showNotification('Recipient user not found', 'error');
        return;
    }

    const sharedKey = CryptoJS.lib.WordArray.random(32).toString();
    const recipientKeyHash = hashPassword(recipientUser.password.substring(0, 10));
    const encryptedKey = CryptoJS.AES.encrypt(sharedKey, recipientKeyHash).toString();
    const timeToken = generateTimeBasedToken();

    const keyShare = {
        id: Date.now().toString(),
        sender: currentUser.username,
        senderId: currentUser.id,
        recipient: recipient,
        recipientId: recipientUser.id,
        encryptedKey: encryptedKey,
        originalKey: sharedKey,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + expiryHours * 3600000).toISOString(),
        accessed: false,
        timeToken: timeToken.token
    };

    let keyShares = JSON.parse(localStorage.getItem(STORAGE_KEYS.KEY_SHARES));

    if (!keyShares.sent[currentUser.id]) keyShares.sent[currentUser.id] = [];
    keyShares.sent[currentUser.id].push(keyShare);

    if (!keyShares.received[recipientUser.id]) keyShares.received[recipientUser.id] = [];
    keyShares.received[recipientUser.id].push(keyShare);

    localStorage.setItem(STORAGE_KEYS.KEY_SHARES, JSON.stringify(keyShares));

    addLog('KEY_SHARED', `Shared encryption key with ${recipient}`, 'medium');
    showNotification(`✅ Key shared with ${recipient}! Valid for ${expiryHours} hours`, 'success');

    loadKeyShares();
    updateSharedKeysCount();
}

function loadKeyShares() {
    const keyShares = JSON.parse(localStorage.getItem(STORAGE_KEYS.KEY_SHARES));

    const receivedKeys = keyShares.received[currentUser.id] || [];
    const receivedKeysList = document.getElementById('receivedKeysList');

    if (receivedKeysList) {
        if (receivedKeys.length === 0) {
            receivedKeysList.innerHTML = '<div class="empty-state"><i class="fas fa-key"></i><p>No keys shared with you</p></div>';
        } else {
            receivedKeysList.innerHTML = receivedKeys.map(key => `
                <div class="key-item">
                    <div class="key-info">
                        <strong>🔑 From: ${escapeHtml(key.sender)}</strong>
                        <p class="key-expiry">Expires: ${formatDate(key.expiresAt)}</p>
                        <p class="key-expiry">Time Token: ${key.timeToken}</p>
                        <p class="key-expiry">Status: ${new Date(key.expiresAt) > new Date() ? '✅ Active' : '❌ Expired'}</p>
                    </div>
                    <div class="key-actions">
                        <button class="decrypt-key-btn" onclick="decryptSharedKey('${key.id}')" ${new Date(key.expiresAt) < new Date() ? 'disabled' : ''}>
                            <i class="fas fa-unlock-alt"></i> Decrypt & Use
                        </button>
                    </div>
                </div>
            `).join('');
        }
    }

    const sentKeys = keyShares.sent[currentUser.id] || [];
    const sentKeysList = document.getElementById('sentKeysList');

    if (sentKeysList) {
        if (sentKeys.length === 0) {
            sentKeysList.innerHTML = '<div class="empty-state"><i class="fas fa-key"></i><p>No keys shared by you</p></div>';
        } else {
            sentKeysList.innerHTML = sentKeys.map(key => `
                <div class="key-item">
                    <div class="key-info">
                        <strong>📤 To: ${escapeHtml(key.recipient)}</strong>
                        <p class="key-expiry">Expires: ${formatDate(key.expiresAt)}</p>
                        <p class="key-expiry">Status: ${new Date(key.expiresAt) > new Date() ? '✅ Active' : '❌ Expired'}</p>
                    </div>
                    <div class="key-actions">
                        <button class="btn-secondary" onclick="revokeSharedKey('${key.id}')" style="background: rgba(255,71,87,0.2);">
                            <i class="fas fa-trash"></i> Revoke
                        </button>
                    </div>
                </div>
            `).join('');
        }
    }
}

function decryptSharedKey(keyId) {
    const keyShares = JSON.parse(localStorage.getItem(STORAGE_KEYS.KEY_SHARES));
    const receivedKeys = keyShares.received[currentUser.id] || [];
    const keyShare = receivedKeys.find(k => k.id === keyId);

    if (!keyShare) {
        showNotification('Key not found', 'error');
        return;
    }

    if (new Date(keyShare.expiresAt) < new Date()) {
        showNotification('Key has expired!', 'error');
        return;
    }

    const timeTokenValid = verifyTimeToken(keyShare.timeToken);
    if (!timeTokenValid) {
        showNotification('Time token invalid! Possible replay attack detected.', 'error');
        addLog('KEY_DECRYPT_FAILED', `Failed time token verification for key from ${keyShare.sender}`, 'high');
        addThreatAlert('Replay Attack Attempt', `Invalid time token for key sharing`, 'high');
        return;
    }

    const users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS));
    const currentUserData = users.find(u => u.id === currentUser.id);
    const userKeyHash = hashPassword(currentUserData.password.substring(0, 10));

    try {
        const decryptedKey = CryptoJS.AES.decrypt(keyShare.encryptedKey, userKeyHash).toString(CryptoJS.enc.Utf8);

        keyShare.accessed = true;
        keyShare.accessedAt = new Date().toISOString();
        localStorage.setItem(STORAGE_KEYS.KEY_SHARES, JSON.stringify(keyShares));

        Swal.fire({
            title: '🔑 Decrypted Key',
            html: `<strong>Shared Key:</strong><br><code style="background: #000; padding: 10px; display: block; margin-top: 10px; word-break: break-all;">${decryptedKey}</code><br><br><small>Use this key to decrypt shared files</small>`,
            icon: 'success',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#00d4ff'
        });

        addLog('KEY_DECRYPTED', `Decrypted shared key from ${keyShare.sender}`, 'low');
        showNotification('Key decrypted successfully!', 'success');

        sessionStorage.setItem('activeSharedKey', decryptedKey);

    } catch (error) {
        showNotification('Failed to decrypt key', 'error');
        addLog('KEY_DECRYPT_FAILED', `Failed to decrypt key from ${keyShare.sender}`, 'high');
    }
}

function revokeSharedKey(keyId) {
    const confirmRevoke = confirm('⚠️ Revoke this shared key? The recipient will no longer be able to use it.');
    if (!confirmRevoke) return;

    const keyShares = JSON.parse(localStorage.getItem(STORAGE_KEYS.KEY_SHARES));

    keyShares.sent[currentUser.id] = keyShares.sent[currentUser.id].filter(k => k.id !== keyId);

    for (let userId in keyShares.received) {
        keyShares.received[userId] = keyShares.received[userId].filter(k => k.id !== keyId);
    }

    localStorage.setItem(STORAGE_KEYS.KEY_SHARES, JSON.stringify(keyShares));

    addLog('KEY_REVOKED', `Revoked shared key ID: ${keyId}`, 'medium');
    showNotification('Key revoked successfully', 'info');
    loadKeyShares();
    updateSharedKeysCount();
}

function updateSharedKeysCount() {
    const keyShares = JSON.parse(localStorage.getItem(STORAGE_KEYS.KEY_SHARES));
    const receivedCount = (keyShares.received[currentUser?.id] || []).length;
    const sentCount = (keyShares.sent[currentUser?.id] || []).length;
    const totalKeys = receivedCount + sentCount;

    const sharedKeysElem = document.getElementById('sharedKeysCount');
    if (sharedKeysElem) sharedKeysElem.textContent = totalKeys;
}

// ==================== ENCRYPTION (AES-256) ====================
function encryptFile(file, password) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = function (e) {
            try {
                const fileData = e.target.result;
                const encrypted = CryptoJS.AES.encrypt(fileData, password).toString();
                resolve(encrypted);
            } catch (error) {
                reject(error);
            }
        };
        reader.onerror = reject;
        reader.readAsDataURL(file);
    });
}

function decryptFile(encryptedData, password) {
    try {
        const decrypted = CryptoJS.AES.decrypt(encryptedData, password);
        const decryptedData = decrypted.toString(CryptoJS.enc.Utf8);
        return decryptedData;
    } catch (error) {
        throw new Error('Decryption failed');
    }
}

function generateEncryptionKey() {
    return currentUser.username + '_' + Date.now() + '_' + Math.random().toString(36).substring(2, 15);
}

// ==================== FILE MANAGEMENT ====================
function setupFileUpload() {
    const uploadArea = document.getElementById('uploadArea');
    const fileInput = document.getElementById('fileInput');

    if (!uploadArea) return;

    uploadArea.addEventListener('click', () => fileInput.click());

    uploadArea.addEventListener('dragover', (e) => {
        e.preventDefault();
        uploadArea.style.borderColor = 'var(--primary)';
    });

    uploadArea.addEventListener('dragleave', () => {
        uploadArea.style.borderColor = 'var(--glass-border)';
    });

    uploadArea.addEventListener('drop', (e) => {
        e.preventDefault();
        uploadArea.style.borderColor = 'var(--glass-border)';
        const files = e.dataTransfer.files;
        if (files.length > 0) handleFileUpload(files[0]);
    });

    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length > 0) handleFileUpload(e.target.files[0]);
        fileInput.value = '';
    });
}

async function handleFileUpload(file) {
    if (!currentUser) {
        alert('Please login first');
        return;
    }

    if (file.size > 10 * 1024 * 1024) {
        showNotification('File too large! Maximum 10MB', 'error');
        return;
    }

    const statusDiv = document.getElementById('encryptionStatus');
    if (statusDiv) {
        statusDiv.innerHTML = '<i class="fas fa-spinner fa-spin"></i> 🔐 Encrypting with AES-256...';
    }

    try {
        const encryptionKey = generateEncryptionKey();
        const encryptedData = await encryptFile(file, encryptionKey);

        const fileRecord = {
            id: Date.now().toString(),
            name: file.name,
            size: file.size,
            type: file.type,
            encryptedData: encryptedData,
            encryptionKey: encryptionKey,
            uploadedAt: new Date().toISOString(),
            userId: currentUser.id
        };

        const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
        if (!allFiles[currentUser.id]) allFiles[currentUser.id] = [];
        allFiles[currentUser.id].push(fileRecord);
        localStorage.setItem(STORAGE_KEYS.FILES, JSON.stringify(allFiles));

        addLog('FILE_UPLOAD', `Uploaded file: ${file.name} (${formatFileSize(file.size)})`, 'low');

        if (statusDiv) {
            statusDiv.innerHTML = '<i class="fas fa-check-circle"></i> ✅ File encrypted and stored!';
            setTimeout(() => { statusDiv.innerHTML = ''; }, 3000);
        }

        loadUserFiles();
        showNotification(`✅ "${file.name}" uploaded and encrypted!`, 'success');

        createAutoBackup();

    } catch (error) {
        console.error('Encryption error:', error);
        if (statusDiv) {
            statusDiv.innerHTML = '<i class="fas fa-exclamation-circle"></i> ❌ Encryption failed!';
            setTimeout(() => { statusDiv.innerHTML = ''; }, 3000);
        }
        showNotification('Encryption failed!', 'error');
    }
}

function loadUserFiles() {
    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const userFiles = allFiles[currentUser?.id] || [];
    const fileCount = document.getElementById('fileCount');
    const filesList = document.getElementById('filesList');
    const shareFileSelect = document.getElementById('shareFileSelect');

    if (fileCount) fileCount.textContent = userFiles.length;

    if (shareFileSelect) {
        shareFileSelect.innerHTML = '<option value="">Select a file to share</option>' +
            userFiles.map(file => `<option value="${file.id}">${escapeHtml(file.name)}</option>`).join('');
    }

    if (!filesList) return;

    if (userFiles.length === 0) {
        filesList.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-cloud-upload-alt"></i>
                <p>No files uploaded yet</p>
                <p style="font-size: 12px;">Files are encrypted with AES-256</p>
            </div>
        `;
        return;
    }

    filesList.innerHTML = userFiles.map(file => `
        <div class="file-item">
            <div class="file-info">
                <i class="fas ${getFileIcon(file.type)}"></i>
                <div>
                    <h4>${escapeHtml(file.name)}</h4>
                    <p>${formatFileSize(file.size)} • ${formatDate(file.uploadedAt)}</p>
                    <p><i class="fas fa-lock"></i> AES-256 Encrypted</p>
                </div>
            </div>
            <div class="file-actions">
                <button onclick="downloadFile('${file.id}')">
                    <i class="fas fa-download"></i> Decrypt
                </button>
                <button onclick="shareFileFromList('${file.id}')">
                    <i class="fas fa-share-alt"></i> Share
                </button>
                <button onclick="deleteFile('${file.id}')" style="background: rgba(255,71,87,0.2);">
                    <i class="fas fa-trash"></i> Delete
                </button>
            </div>
        </div>
    `).join('');
}

async function downloadFile(fileId) {
    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const file = allFiles[currentUser.id].find(f => f.id === fileId);

    if (!file) {
        alert('File not found');
        return;
    }

    try {
        const decryptedData = decryptFile(file.encryptedData, file.encryptionKey);

        const a = document.createElement('a');
        a.href = decryptedData;
        a.download = file.name;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);

        addLog('FILE_DOWNLOAD', `Downloaded file: ${file.name}`, 'low');
        showNotification(`✅ "${file.name}" decrypted and downloaded!`, 'success');

    } catch (error) {
        alert('❌ Decryption failed! File may be corrupted.');
        addLog('DECRYPT_FAILED', `Failed to decrypt: ${file.name}`, 'high');
    }
}

function deleteFile(fileId) {
    const confirmDelete = confirm('⚠️ Permanently delete this file?');
    if (!confirmDelete) return;

    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const userFiles = allFiles[currentUser.id];
    const fileIndex = userFiles.findIndex(f => f.id === fileId);

    if (fileIndex !== -1) {
        const deletedFile = userFiles[fileIndex];
        userFiles.splice(fileIndex, 1);
        allFiles[currentUser.id] = userFiles;
        localStorage.setItem(STORAGE_KEYS.FILES, JSON.stringify(allFiles));

        addLog('FILE_DELETE', `Deleted file: ${deletedFile.name}`, 'medium');
        loadUserFiles();
        showNotification(`🗑️ "${deletedFile.name}" deleted`, 'info');
    }
}

function shareFileFromList(fileId) {
    document.getElementById('shareFileSelect').value = fileId;
    switchTab('sharing');
    const sharingBtn = document.querySelector('.tab-btn[onclick*="sharing"]');
    if (sharingBtn) sharingBtn.classList.add('active');
}

// ==================== FILE SHARING WITH REAL EMAIL ====================
async function createShareLink() {
    const fileId = document.getElementById('shareFileSelect').value;
    const recipientEmail = document.getElementById('shareEmail').value.trim();
    const expiryHours = parseInt(document.getElementById('shareExpiry').value);

    if (!fileId) {
        showNotification('Please select a file to share', 'error');
        return;
    }

    if (!recipientEmail) {
        showNotification('Please enter recipient email address', 'error');
        return;
    }

    if (!recipientEmail.includes('@')) {
        showNotification('Please enter a valid email address', 'error');
        return;
    }

    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const file = allFiles[currentUser.id]?.find(f => f.id === fileId);

    if (!file) {
        showNotification('File not found', 'error');
        return;
    }

    const shareId = Date.now().toString();
    const timeToken = generateTimeBasedToken();

    // Build the secure access link
    const shareLink = `${window.location.origin}${window.location.pathname}?share=${shareId}&token=${timeToken.token}`;

    // Calculate expiry text
    const expiryDate = new Date(Date.now() + expiryHours * 3600000);
    const expiryText = `${expiryHours} hour${expiryHours > 1 ? 's' : ''} (${expiryDate.toLocaleString()})`;

    // Save shared link data
    const shares = JSON.parse(localStorage.getItem(STORAGE_KEYS.SHARED_LINKS));
    if (!shares[currentUser.id]) shares[currentUser.id] = [];

    shares[currentUser.id].push({
        id: shareId,
        fileId: fileId,
        fileName: file.name,
        recipient: recipientEmail,
        userId: currentUser.id,
        createdAt: new Date().toISOString(),
        expiresAt: expiryDate.toISOString(),
        accessCount: 0,
        timeToken: timeToken.token
    });

    localStorage.setItem(STORAGE_KEYS.SHARED_LINKS, JSON.stringify(shares));

    // Show "Sending email..." notification
    showNotification('📧 Sending share notification email...', 'info');

    // Build the secure access link using the full current URL (reliable for file:/// paths)
    const baseUrl = window.location.href.split('?')[0];
    const rawShareLink = `${baseUrl}?share=${shareId}&token=${timeToken.token}`;
    const clickableLink = `<a href="${rawShareLink}" style="color: #00d4ff; text-decoration: underline; font-weight: bold;">Click here to access your secure file</a>`;

    // Send real email via EmailJS
    const emailResult = await sendFileShareEmail(recipientEmail, file.name, rawShareLink, expiryText, clickableLink);

    if (emailResult.success) {
        addLog('FILE_SHARE_EMAIL', `Shared file: ${file.name} — email sent to ${recipientEmail}`, 'medium');

        Swal.fire({
            title: '✅ File Shared & Email Sent!',
            html: `
                <div style="text-align: center;">
                    <i class="fas fa-envelope-open-text" style="font-size: 48px; color: #2ed573;"></i>
                    <p style="margin-top: 15px;">A secure share notification has been sent to:</p>
                    <p><strong>${recipientEmail}</strong></p>
                    <hr style="border-color: rgba(255,255,255,0.1); margin: 15px 0;">
                    <p>📁 <strong>${escapeHtml(file.name)}</strong></p>
                    <p>⏳ Expires in: <strong>${expiryText}</strong></p>
                    <p style="font-size: 12px; color: #a0a0a0; margin-top: 10px;">The recipient will receive an email with the access link.</p>
                </div>
            `,
            icon: 'success',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#00d4ff'
        });

        showNotification(`✅ Share email sent to ${recipientEmail}!`, 'success');
    } else {
        addLog('FILE_SHARE', `Shared file: ${file.name} with ${recipientEmail} (email failed)`, 'medium');

        Swal.fire({
            title: '⚠️ File Shared — Email Failed',
            html: `
                <div style="text-align: center;">
                    <i class="fas fa-exclamation-triangle" style="font-size: 48px; color: #ffa502;"></i>
                    <p style="margin-top: 15px;">The share link was created, but the email could not be delivered.</p>
                    <p>Please share this link manually:</p>
                    <code style="background: #000; padding: 10px; display: block; margin-top: 10px; word-break: break-all; font-size: 12px;">${shareLink}</code>
                    <p style="margin-top: 10px;"><strong>Recipient:</strong> ${recipientEmail}</p>
                    <p style="font-size: 12px; color: #a0a0a0;">Error: ${emailResult.message}</p>
                </div>
            `,
            icon: 'warning',
            background: '#0a0e1a',
            color: '#fff',
            confirmButtonColor: '#ffa502'
        });

        showNotification('⚠️ Share link created but email failed. Copy the link manually.', 'warning');
    }

    loadSharedLinks();
}

function loadSharedLinks() {
    const shares = JSON.parse(localStorage.getItem(STORAGE_KEYS.SHARED_LINKS));
    const userShares = shares[currentUser?.id] || [];
    const sharedLinksList = document.getElementById('sharedLinksList');

    if (!sharedLinksList) return;

    if (userShares.length === 0) {
        sharedLinksList.innerHTML = '<div class="empty-state"><i class="fas fa-share-alt"></i><p>No shared links</p></div>';
        return;
    }

    sharedLinksList.innerHTML = userShares.map(share => `
        <div class="share-item">
            <div>
                <strong>${escapeHtml(share.fileName)}</strong>
                <p>Shared with: ${share.recipient} • Accessed: ${share.accessCount} times</p>
                <p>Expires: ${formatDate(share.expiresAt)}</p>
                <p>Time Token: ${share.timeToken}</p>
            </div>
            <button onclick="revokeShare('${share.id}')" class="btn-secondary" style="width: auto; padding: 8px 16px;">
                <i class="fas fa-trash"></i> Revoke
            </button>
        </div>
    `).join('');
}

function revokeShare(shareId) {
    const shares = JSON.parse(localStorage.getItem(STORAGE_KEYS.SHARED_LINKS));
    shares[currentUser.id] = shares[currentUser.id].filter(s => s.id !== shareId);
    localStorage.setItem(STORAGE_KEYS.SHARED_LINKS, JSON.stringify(shares));
    loadSharedLinks();
    showNotification('Share link revoked', 'info');
}

// ==================== BACKUP & RECOVERY ====================
function createBackup() {
    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const userFiles = allFiles[currentUser.id] || [];

    const backup = {
        id: Date.now().toString(),
        timestamp: new Date().toISOString(),
        fileCount: userFiles.length,
        files: userFiles,
        size: userFiles.reduce((sum, f) => sum + f.size, 0)
    };

    const backups = JSON.parse(localStorage.getItem(STORAGE_KEYS.BACKUPS));
    if (!backups[currentUser.id]) backups[currentUser.id] = [];
    backups[currentUser.id].push(backup);

    if (backups[currentUser.id].length > 10) backups[currentUser.id].shift();

    localStorage.setItem(STORAGE_KEYS.BACKUPS, JSON.stringify(backups));

    addLog('BACKUP_CREATED', `Created backup with ${userFiles.length} files`, 'low');
    showNotification('✅ Backup created successfully!', 'success');
    loadBackups();
}

function createAutoBackup() {
    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const fileCount = allFiles[currentUser.id]?.length || 0;

    if (fileCount % 5 === 0 && fileCount > 0) {
        createBackup();
    }
}

function loadBackups() {
    const backups = JSON.parse(localStorage.getItem(STORAGE_KEYS.BACKUPS));
    const userBackups = backups[currentUser?.id] || [];
    const backupList = document.getElementById('backupList');
    const lastBackupSpan = document.getElementById('lastBackup');
    const backupCountSpan = document.getElementById('backupCount');

    if (lastBackupSpan && userBackups.length > 0) {
        lastBackupSpan.textContent = formatDate(userBackups[userBackups.length - 1].timestamp);
    }
    if (backupCountSpan) backupCountSpan.textContent = userBackups.length;

    if (!backupList) return;

    if (userBackups.length === 0) {
        backupList.innerHTML = '<div class="empty-state"><i class="fas fa-database"></i><p>No backups available</p></div>';
        return;
    }

    backupList.innerHTML = userBackups.slice().reverse().map(backup => `
        <div class="backup-item">
            <div>
                <strong>Backup ${formatDate(backup.timestamp)}</strong>
                <p>${backup.fileCount} files • ${formatFileSize(backup.size)}</p>
            </div>
            <button onclick="restoreBackup('${backup.id}')" class="btn-secondary" style="width: auto; padding: 8px 16px;">
                <i class="fas fa-undo"></i> Restore
            </button>
        </div>
    `).join('');
}

function restoreBackup(backupId) {
    const confirmRestore = confirm('⚠️ Restoring will replace all current files. Continue?');
    if (!confirmRestore) return;

    const backups = JSON.parse(localStorage.getItem(STORAGE_KEYS.BACKUPS));
    const backup = backups[currentUser.id].find(b => b.id === backupId);

    if (backup) {
        const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
        allFiles[currentUser.id] = backup.files;
        localStorage.setItem(STORAGE_KEYS.FILES, JSON.stringify(allFiles));

        addLog('BACKUP_RESTORED', `Restored backup from ${formatDate(backup.timestamp)}`, 'high');
        loadUserFiles();
        showNotification('✅ Files restored from backup!', 'success');
    }
}

// ==================== ADMIN PANEL ====================
function loadAdminPanel() {
    if (currentUser.role !== 'admin') return;

    const users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS));
    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    const threats = JSON.parse(localStorage.getItem(STORAGE_KEYS.THREATS));
    const keyShares = JSON.parse(localStorage.getItem(STORAGE_KEYS.KEY_SHARES));

    let totalFiles = 0;
    Object.values(allFiles).forEach(userFiles => {
        totalFiles += userFiles.length;
    });

    let totalKeys = 0;
    for (let userId in keyShares.sent) {
        totalKeys += keyShares.sent[userId].length;
    }

    const totalUsersElem = document.getElementById('totalUsers');
    const totalFilesElem = document.getElementById('totalFiles');
    const totalThreatsElem = document.getElementById('totalThreats');
    const totalKeysElem = document.getElementById('totalKeys');

    if (totalUsersElem) totalUsersElem.textContent = users.length;
    if (totalFilesElem) totalFilesElem.textContent = totalFiles;
    if (totalThreatsElem) totalThreatsElem.textContent = threats.length;
    if (totalKeysElem) totalKeysElem.textContent = totalKeys;

    const userList = document.getElementById('userListAdmin');
    if (userList) {
        userList.innerHTML = users.map(user => `
            <div class="user-item">
                <div>
                    <strong>${escapeHtml(user.username)}</strong>
                    <p>${user.role} • ${user.email}</p>
                    <p>2FA: ${user.mfaEnabled ? '✅ Enabled' : '❌ Disabled'}</p>
                    <p>Last login: ${user.lastLogin ? formatDate(user.lastLogin) : 'Never'}</p>
                </div>
                ${user.username !== 'admin' ? `
                <div>
                    <button onclick="deleteUser('${user.id}')" class="btn-secondary" style="width: auto; padding: 5px 10px; margin: 0;">
                        <i class="fas fa-trash"></i> Delete
                    </button>
                </div>
                ` : ''}
            </div>
        `).join('');
    }
}

function deleteUser(userId) {
    const confirmDelete = confirm('⚠️ Delete this user? All their files will be lost!');
    if (!confirmDelete) return;

    const users = JSON.parse(localStorage.getItem(STORAGE_KEYS.USERS));
    const filteredUsers = users.filter(u => u.id !== userId);
    localStorage.setItem(STORAGE_KEYS.USERS, JSON.stringify(filteredUsers));

    const allFiles = JSON.parse(localStorage.getItem(STORAGE_KEYS.FILES));
    delete allFiles[userId];
    localStorage.setItem(STORAGE_KEYS.FILES, JSON.stringify(allFiles));

    addLog('ADMIN_DELETE_USER', `Admin deleted user ID: ${userId}`, 'medium');
    loadAdminPanel();
    showNotification('User deleted successfully', 'info');
}

// ==================== UTILITY FUNCTIONS ====================
function getFileIcon(fileType) {
    if (fileType.includes('image')) return 'fa-image';
    if (fileType.includes('pdf')) return 'fa-file-pdf';
    if (fileType.includes('text')) return 'fa-file-alt';
    if (fileType.includes('video')) return 'fa-video';
    if (fileType.includes('audio')) return 'fa-music';
    if (fileType.includes('zip') || fileType.includes('rar')) return 'fa-file-archive';
    return 'fa-file';
}

function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatDate(dateString) {
    const date = new Date(dateString);
    const now = new Date();
    const diff = now - date;

    if (diff < 60000) return 'Just now';
    if (diff < 3600000) return Math.floor(diff / 60000) + ' minutes ago';
    if (diff < 86400000) return Math.floor(diff / 3600000) + ' hours ago';
    if (diff < 604800000) return Math.floor(diff / 86400000) + ' days ago';
    return date.toLocaleDateString();
}

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

function showNotification(message, type) {
    const notification = document.createElement('div');
    const icon = type === 'success' ? 'fa-check-circle' : type === 'error' ? 'fa-exclamation-circle' : type === 'warning' ? 'fa-exclamation-triangle' : 'fa-info-circle';
    const bgColor = type === 'success' ? '#2ed573' : type === 'error' ? '#ff4757' : type === 'warning' ? '#ffa502' : '#00d4ff';

    notification.innerHTML = `<i class="fas ${icon}"></i> ${message}`;
    notification.style.cssText = `
        position: fixed;
        bottom: 20px;
        right: 20px;
        background: ${bgColor};
        color: white;
        padding: 12px 20px;
        border-radius: 10px;
        z-index: 10000;
        animation: slideIn 0.3s ease;
        font-size: 14px;
        box-shadow: 0 5px 15px rgba(0,0,0,0.3);
    `;

    document.body.appendChild(notification);
    setTimeout(() => notification.remove(), 3000);
}