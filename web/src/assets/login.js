(function () {
  const isZh = navigator.language.startsWith('zh');
  const t = {
    subtitle: isZh ? '控制台访问认证' : 'Console Access Authentication',
    placeholder: isZh ? '访问密码' : 'Access password',
    login: isZh ? '登录' : 'Log In',
    loggingIn: isZh ? '登录中…' : 'Logging in…',
    loginSuccess: isZh ? '登录成功' : 'Success',
    wrongPassword: isZh ? '密码错误，请重新输入' : 'Incorrect password. Please try again.',
    networkError: isZh ? '网络连接失败，请稍后重试' : 'Connection failed. Please try again.',
    showPwd: isZh ? '显示密码' : 'Show password',
    hidePwd: isZh ? '隐藏密码' : 'Hide password',
  };

  // Set localized text
  const subEl = document.getElementById('t-subtitle');
  if (subEl) subEl.textContent = t.subtitle;
  const pwdInput = document.getElementById('password');
  if (pwdInput) pwdInput.placeholder = t.placeholder;
  const btnText = document.getElementById('btn-text');
  if (btnText) btnText.textContent = t.login;
  const toggleBtn = document.getElementById('toggle-pwd');
  if (toggleBtn) {
    toggleBtn.title = t.showPwd;
    toggleBtn.setAttribute('aria-label', t.showPwd);
  }

  // Eye toggle
  const eyeIcon = document.getElementById('eye-icon');
  const eyeOffIcon = document.getElementById('eye-off-icon');
  if (toggleBtn && pwdInput) {
    toggleBtn.addEventListener('click', function () {
      const isPwd = pwdInput.type === 'password';
      pwdInput.type = isPwd ? 'text' : 'password';
      if (eyeIcon) eyeIcon.classList.toggle('hidden', isPwd);
      if (eyeOffIcon) eyeOffIcon.classList.toggle('hidden', !isPwd);
      const label = isPwd ? t.hidePwd : t.showPwd;
      toggleBtn.title = label;
      toggleBtn.setAttribute('aria-label', label);
      pwdInput.focus();
    });
  }

  const form = document.getElementById('login-form');
  const errorBox = document.getElementById('error-box');
  const errorMsg = document.getElementById('error-msg');
  const submitBtn = document.getElementById('submit-btn');
  const spinner = document.getElementById('btn-spinner');

  function showError(msg) {
    if (!errorBox || !errorMsg) return;
    errorMsg.textContent = msg;
    errorBox.classList.remove('hidden');
    if (pwdInput) {
      pwdInput.classList.remove('shake');
      void pwdInput.offsetWidth; // trigger reflow
      pwdInput.classList.add('shake');
      pwdInput.focus();
      pwdInput.select();
    }
  }

  function hideError() {
    if (errorBox) errorBox.classList.add('hidden');
    if (pwdInput) pwdInput.classList.remove('shake');
  }

  if (form && pwdInput && submitBtn) {
    pwdInput.addEventListener('input', hideError);

    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      hideError();

      const password = pwdInput.value;
      if (!password) {
        showError(t.wrongPassword);
        return;
      }

      submitBtn.disabled = true;
      if (btnText) btnText.textContent = t.loggingIn;
      if (spinner) spinner.classList.remove('hidden');

      try {
        const res = await fetch('login', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json',
          },
          body: JSON.stringify({ password: password }),
        });

        if (res.ok) {
          if (btnText) btnText.textContent = t.loginSuccess;
          const params = new URLSearchParams(window.location.search);
          const redirect = params.get('redirect') || './';
          window.location.href = redirect;
          return;
        }

        if (res.status === 401) {
          showError(t.wrongPassword);
        } else {
          showError(t.networkError);
        }
      } catch (err) {
        showError(t.networkError);
      } finally {
        submitBtn.disabled = false;
        if (btnText) btnText.textContent = t.login;
        if (spinner) spinner.classList.add('hidden');
      }
    });
  }
})();
