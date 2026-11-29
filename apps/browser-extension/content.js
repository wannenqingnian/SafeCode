function setNativeInputValue(input, value) {
  if (!input || !value) return;
  const setter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype,
    'value'
  )?.set;
  if (setter) setter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

function findLoginInputs() {
  const inputs = Array.from(document.querySelectorAll('input')).filter((el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && !el.disabled && !el.readOnly;
  });
  const pwd = inputs.find((el) => el.type === 'password');
  let user = inputs.find((el) => {
    const t = (el.type || '').toLowerCase();
    const meta = `${el.name} ${el.id} ${el.autocomplete}`.toLowerCase();
    return t === 'email' || (t === 'text' && /user|mail|login|account|phone/.test(meta));
  });
  if (!user && pwd) {
    const idx = inputs.indexOf(pwd);
    for (let i = idx - 1; i >= 0; i--) {
      const t = (inputs[i].type || 'text').toLowerCase();
      if (t === 'text' || t === 'email' || t === 'tel') {
        user = inputs[i];
        break;
      }
    }
  }
  return { user, pwd };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.type === 'FILL_CREDENTIALS' && sender.id === chrome.runtime.id &&
      window === window.top && location.protocol === 'https:' && msg.origin === location.origin) {
    const { user, pwd } = findLoginInputs();
    if (user && msg.username) setNativeInputValue(user, msg.username);
    if (pwd && msg.password) setNativeInputValue(pwd, msg.password);
    sendResponse({ filled: Boolean(user || pwd) });
  }
});
