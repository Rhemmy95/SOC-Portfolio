// Greenbone Community UI adapter. Only a public marker is sent from the browser.
// The private login exchange happens in greenbone_web.py after Authentik authentication.
(async () => {
  if (!['/', '/index.html'].includes(location.pathname)) return;
  const who = await fetch('/cv/who', {cache: 'no-store'});
  if (!who.ok) return;
  const {user, active} = await who.json();
  if (!/^cv-[a-f0-9]{20}$/.test(user)) return;
  if (!active || localStorage.username !== user) {
    localStorage.removeItem('token');
    localStorage.removeItem('username');
  }
  const deadline = performance.now() + 30000;
  const tick = setInterval(() => {
    if (performance.now() > deadline) { clearInterval(tick); return; }
    const login = document.querySelector('input[name=username],input[name=login],input[type=text]');
    const password = document.querySelector('input[type=password]');
    if (!login || !password || document.activeElement === password) return;
    clearInterval(tick);
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    for (const [field, value] of [[login, user], [password, 'covain-managed-session']]) {
      set.call(field, value);
      field.dispatchEvent(new Event('input', {bubbles: true}));
    }
    setTimeout(() => {
      const submit = [...document.querySelectorAll('button')].find(b => b.innerText.trim() === 'Sign in');
      if (submit) submit.click();
      else if (password.form) password.form.requestSubmit();
    }, 250);
  }, 120);
})().catch(() => {});
