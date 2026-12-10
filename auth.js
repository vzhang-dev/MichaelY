/**
 * Client-Side Access Control (Apple-Style Lock Screen)
 * Protects index.html using salted SHA-256 verification.
 */
(function () {
    // Only enforce password on index.html (or root path)
    const path = decodeURIComponent(window.location.pathname || '');
    const fileName = path.split('/').pop().toLowerCase();
    if (fileName !== '' && fileName !== 'index.html') {
        return;
    }

    const STORAGE_KEY = 'michael_portal_auth_v1';
    const SALT = 'michael_salt_2027:';
    const VALID_HASHES = [
        'f110daff46b09b2fc7fe7e3d6cb9e595406b7fb0ccf2d0764de13a3a3f308d2a'
    ];

    function getStoredToken() {
        try {
            const token = localStorage.getItem(STORAGE_KEY) || sessionStorage.getItem(STORAGE_KEY);
            if (token) return token;
        } catch (e) {}
        try {
            if (window.name && window.name.indexOf(STORAGE_KEY + '=') === 0) {
                return window.name.slice((STORAGE_KEY + '=').length);
            }
        } catch (e) {}
        return null;
    }

    function saveToken(hash, rememberDevice) {
        try {
            if (rememberDevice) {
                localStorage.setItem(STORAGE_KEY, hash);
            } else {
                sessionStorage.setItem(STORAGE_KEY, hash);
            }
        } catch (e) {}
        try {
            window.name = STORAGE_KEY + '=' + hash;
        } catch (e) {}
    }

    function clearToken() {
        try {
            localStorage.removeItem(STORAGE_KEY);
            sessionStorage.removeItem(STORAGE_KEY);
        } catch (e) {}
        try {
            if (window.name && window.name.indexOf(STORAGE_KEY + '=') === 0) {
                window.name = '';
            }
        } catch (e) {}
    }

    function isAuthorized() {
        const token = getStoredToken();
        return Boolean(token && VALID_HASHES.includes(token));
    }

    // Pure-JS SHA-256 fallback for non-secure contexts (e.g. file://)
    function sha256Fallback(ascii) {
        function rightRotate(value, amount) {
            return (value >>> amount) | (value << (32 - amount));
        }
        const mathPow = Math.pow;
        const maxWord = mathPow(2, 32);
        const lengthProperty = 'length';
        let i, j;
        let result = '';
        const words = [];
        const asciiBitLength = ascii[lengthProperty] * 8;
        let hash = sha256Fallback.h = sha256Fallback.h || [];
        const k = sha256Fallback.k = sha256Fallback.k || [];
        let primeCounter = k[lengthProperty];
        const isComposite = {};
        for (let candidate = 2; primeCounter < 64; candidate++) {
            if (!isComposite[candidate]) {
                for (i = 0; i < 313; i += candidate) {
                    isComposite[i] = candidate;
                }
                hash[primeCounter] = (mathPow(candidate, .5) * maxWord) | 0;
                k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
            }
        }
        ascii += '\x80';
        while (ascii[lengthProperty] % 64 - 56) ascii += '\x00';
        for (i = 0; i < ascii[lengthProperty]; i++) {
            j = ascii.charCodeAt(i);
            if (j >> 8) return '';
            words[i >> 2] |= j << ((3 - i) % 4) * 8;
        }
        words[words[lengthProperty]] = ((asciiBitLength / maxWord) | 0);
        words[words[lengthProperty]] = (asciiBitLength);
        for (j = 0; j < words[lengthProperty];) {
            const w = words.slice(j, j += 16);
            const oldHash = hash;
            hash = hash.slice(0, 8);
            for (i = 0; i < 64; i++) {
                const i2 = i + j;
                const w15 = w[i - 15], w2 = w[i - 2];
                const a = hash[0], e = hash[4];
                const temp1 = hash[7]
                    + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
                    + ((e & hash[5]) ^ ((~e) & hash[6]))
                    + k[i]
                    + (w[i] = (i < 16) ? w[i] : (
                        w[i - 16]
                        + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
                        + w[i - 7]
                        + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
                    ) | 0);
                const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
                    + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
                hash = [(temp1 + temp2) | 0].concat(hash);
                hash[4] = (hash[4] + temp1) | 0;
            }
            for (i = 0; i < 8; i++) {
                hash[i] = (hash[i] + oldHash[i]) | 0;
            }
        }
        for (i = 0; i < 8; i++) {
            for (j = 3; j + 1; j--) {
                const b = (hash[i] >> (j * 8)) & 255;
                result += ((b < 16) ? 0 : '') + b.toString(16);
            }
        }
        return result;
    }

    async function sha256WithSalt(input) {
        const raw = SALT + input.trim();
        if (window.crypto && window.crypto.subtle && typeof window.crypto.subtle.digest === 'function') {
            try {
                const msgBuffer = new TextEncoder().encode(raw);
                const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
                const hashArray = Array.from(new Uint8Array(hashBuffer));
                return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
            } catch (e) {}
        }
        const utf8 = unescape(encodeURIComponent(raw));
        return sha256Fallback(utf8);
    }

    function addLockButton() {
        if (document.getElementById('portal-lock-btn')) return;
        const btn = document.createElement('button');
        btn.id = 'portal-lock-btn';
        btn.title = 'Lock Portal (锁定页面)';
        btn.innerHTML = '🔒 Lock';
        btn.style.cssText = [
            'position:fixed',
            'bottom:18px',
            'right:18px',
            'z-index:99990',
            'background:rgba(255,255,255,0.88)',
            'backdrop-filter:saturate(180%) blur(16px)',
            '-webkit-backdrop-filter:saturate(180%) blur(16px)',
            'border:1px solid rgba(0,0,0,0.1)',
            'border-radius:999px',
            'padding:7px 14px',
            'font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",sans-serif',
            'font-size:12px',
            'font-weight:600',
            'color:#1d1d1f',
            'cursor:pointer',
            'box-shadow:0 2px 10px rgba(0,0,0,0.08)',
            'transition:all 0.2s ease'
        ].join(';');
        btn.onmouseenter = function () { btn.style.transform = 'scale(1.04)'; };
        btn.onmouseleave = function () { btn.style.transform = 'scale(1)'; };
        btn.onclick = function () {
            clearToken();
            window.location.reload();
        };
        document.body.appendChild(btn);
    }

    if (isAuthorized()) {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', addLockButton);
        } else {
            addLockButton();
        }
        return;
    }

    // Hide page content immediately before DOM paints
    const hideStyle = document.createElement('style');
    hideStyle.id = 'portal-auth-hide-style';
    hideStyle.textContent = `
        html.portal-locked body > *:not(#portal-auth-overlay) {
            display: none !important;
        }
        html.portal-locked body {
            overflow: hidden !important;
            background: #f5f5f7 !important;
        }
        @keyframes portalShake {
            0%, 100% { transform: translateX(0); }
            20%, 60% { transform: translateX(-8px); }
            40%, 80% { transform: translateX(8px); }
        }
    `;
    document.documentElement.classList.add('portal-locked');
    (document.head || document.documentElement).appendChild(hideStyle);

    function mountLockScreen() {
        if (document.getElementById('portal-auth-overlay')) return;

        const overlay = document.createElement('div');
        overlay.id = 'portal-auth-overlay';
        overlay.style.cssText = [
            'position:fixed',
            'inset:0',
            'z-index:99999',
            'display:flex',
            'align-items:center',
            'justify-content:center',
            'padding:24px',
            'background:radial-gradient(circle at 50% 20%, #ffffff 0%, #f5f5f7 65%, #e8e8ed 100%)',
            'font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC","Helvetica Neue",Arial,sans-serif',
            '-webkit-font-smoothing:antialiased'
        ].join(';');

        overlay.innerHTML = `
            <div id="portal-auth-card" style="
                width: 100%;
                max-width: 380px;
                background: rgba(255, 255, 255, 0.85);
                backdrop-filter: saturate(180%) blur(24px);
                -webkit-backdrop-filter: saturate(180%) blur(24px);
                border-radius: 24px;
                padding: 36px 30px 30px;
                box-shadow: 0 20px 50px rgba(0, 0, 0, 0.08), 0 1px 3px rgba(0, 0, 0, 0.04);
                border: 1px solid rgba(255, 255, 255, 0.7);
                text-align: center;
                color: #1d1d1f;
            ">
                <div style="
                    width: 56px;
                    height: 56px;
                    margin: 0 auto 18px;
                    border-radius: 16px;
                    background: linear-gradient(135deg, #0071e3 0%, #42a1ec 100%);
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    box-shadow: 0 8px 20px rgba(0, 113, 227, 0.28);
                    font-size: 26px;
                    color: #fff;
                ">🔒</div>
                <h2 style="
                    margin: 0 0 6px;
                    font-size: 22px;
                    font-weight: 700;
                    letter-spacing: -0.01em;
                    color: #1d1d1f;
                ">Activities Portal</h2>
                <p style="
                    margin: 0 0 24px;
                    font-size: 13.5px;
                    color: #86868b;
                    line-height: 1.45;
                ">Please enter the access passcode to view.<br>请输入访问密码以解锁页面</p>
                <form id="portal-auth-form" style="display: flex; flex-direction: column; gap: 12px; margin: 0;">
                    <input
                        id="portal-auth-input"
                        type="password"
                        placeholder="Passcode / 访问密码"
                        autocomplete="current-password"
                        required
                        style="
                            width: 100%;
                            padding: 13px 16px;
                            border-radius: 12px;
                            border: 1px solid rgba(0, 0, 0, 0.12);
                            background: #ffffff;
                            font-size: 15px;
                            color: #1d1d1f;
                            outline: none;
                            box-sizing: border-box;
                            text-align: center;
                            letter-spacing: 0.08em;
                            transition: border-color 0.2s, box-shadow 0.2s;
                        "
                    />
                    <label style="
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        gap: 6px;
                        font-size: 12.5px;
                        color: #86868b;
                        cursor: pointer;
                        user-select: none;
                        margin: 2px 0 4px;
                    ">
                        <input id="portal-auth-remember" type="checkbox" checked style="accent-color: #0071e3; cursor: pointer;" />
                        Remember on this device (在此设备上保持解锁)
                    </label>
                    <button
                        type="submit"
                        style="
                            width: 100%;
                            padding: 13px 16px;
                            border-radius: 12px;
                            border: none;
                            background: #0071e3;
                            color: #ffffff;
                            font-size: 15px;
                            font-weight: 600;
                            cursor: pointer;
                            transition: background 0.2s, transform 0.1s;
                        "
                    >
                        Unlock · 解锁
                    </button>
                </form>
                <div id="portal-auth-error" style="
                    min-height: 18px;
                    margin-top: 10px;
                    font-size: 12.5px;
                    font-weight: 500;
                    color: #ff3b30;
                    opacity: 0;
                    transition: opacity 0.2s;
                ">
                    Incorrect passcode. Please try again. (密码错误)
                </div>
            </div>
        `;

        document.body.appendChild(overlay);

        const form = document.getElementById('portal-auth-form');
        const input = document.getElementById('portal-auth-input');
        const remember = document.getElementById('portal-auth-remember');
        const errorEl = document.getElementById('portal-auth-error');
        const card = document.getElementById('portal-auth-card');

        input.addEventListener('focus', function () {
            input.style.borderColor = '#0071e3';
            input.style.boxShadow = '0 0 0 3px rgba(0, 113, 227, 0.18)';
        });
        input.addEventListener('blur', function () {
            input.style.borderColor = 'rgba(0, 0, 0, 0.12)';
            input.style.boxShadow = 'none';
        });

        setTimeout(() => input.focus(), 50);

        form.addEventListener('submit', async function (e) {
            e.preventDefault();
            const val = input.value || '';
            const hash = await sha256WithSalt(val);
            if (VALID_HASHES.includes(hash)) {
                saveToken(hash, remember.checked);
                document.documentElement.classList.remove('portal-locked');
                if (hideStyle.parentNode) hideStyle.parentNode.removeChild(hideStyle);
                if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
                addLockButton();
            } else {
                errorEl.style.opacity = '1';
                card.style.animation = 'none';
                void card.offsetWidth;
                card.style.animation = 'portalShake 0.38s ease';
                input.value = '';
                input.focus();
            }
        });
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', mountLockScreen);
    } else {
        mountLockScreen();
    }
})();
