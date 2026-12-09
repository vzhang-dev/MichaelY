/**
 * Client-Side Access Control (Apple-Style Lock Screen)
 * Protects all HTML pages on GitHub Pages using salted SHA-256 verification.
 */
(function () {
    const STORAGE_KEY = 'michael_portal_auth_v1';
    const SALT = 'michael_salt_2027:';
    const VALID_HASHES = [
        'f110daff46b09b2fc7fe7e3d6cb9e595406b7fb0ccf2d0764de13a3a3f308d2a'
    ];

    function isAuthorized() {
        try {
            const token = localStorage.getItem(STORAGE_KEY) || sessionStorage.getItem(STORAGE_KEY);
            return token && VALID_HASHES.includes(token);
        } catch (e) {
            return false;
        }
    }

    async function sha256WithSalt(input) {
        const msgBuffer = new TextEncoder().encode(SALT + input.trim());
        const hashBuffer = await crypto.subtle.digest('SHA-256', msgBuffer);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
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
            try {
                localStorage.removeItem(STORAGE_KEY);
                sessionStorage.removeItem(STORAGE_KEY);
            } catch (e) {}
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
    document.head.appendChild(hideStyle);

    function mountLockScreen() {
        if (document.getElementById('portal-auth-overlay')) return;

        const overlay = document.createElement('div');
        overlay.id = 'portal-auth-overlay';
        overlay.style.cssText = [
            'position:fixed',
            'inset:0',
            'z-index:2147483647',
            'display:flex',
            'align-items:center',
            'justify-content:center',
            'padding:20px',
            'background:radial-gradient(circle at 50% 20%, #ffffff 0%, #f2f2f7 65%, #e5e5ea 100%)',
            'font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Helvetica Neue",sans-serif',
            'color:#1d1d1f'
        ].join(';');

        overlay.innerHTML = `
            <div id="portal-auth-card" style="
                width: 100%;
                max-width: 380px;
                background: rgba(255, 255, 255, 0.86);
                backdrop-filter: saturate(180%) blur(24px);
                -webkit-backdrop-filter: saturate(180%) blur(24px);
                border-radius: 24px;
                padding: 36px 30px 30px;
                box-shadow: 0 20px 50px rgba(0, 0, 0, 0.08), 0 1px 3px rgba(0, 0, 0, 0.04);
                border: 1px solid rgba(255, 255, 255, 0.7);
                text-align: center;
                box-sizing: border-box;
            ">
                <div style="
                    width: 56px;
                    height: 56px;
                    margin: 0 auto 18px;
                    border-radius: 16px;
                    background: linear-gradient(135deg, #0071e3 0%, #409cff 100%);
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    box-shadow: 0 8px 20px rgba(0, 113, 227, 0.28);
                ">
                    <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
                        <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                    </svg>
                </div>
                <h2 style="margin: 0 0 6px; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: #1d1d1f;">
                    Private Academic Portal
                </h2>
                <p style="margin: 0 0 24px; font-size: 13.5px; color: #86868b; line-height: 1.45;">
                    Please enter the access passcode to view this page.<br>请输入访问密码以解锁内容
                </p>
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
                try {
                    if (remember.checked) {
                        localStorage.setItem(STORAGE_KEY, hash);
                    } else {
                        sessionStorage.setItem(STORAGE_KEY, hash);
                    }
                } catch (err) {}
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
