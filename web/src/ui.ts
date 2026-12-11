export function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const value = document.getElementById(id);
  if (!value) throw new Error(`Missing page element: ${id}`);
  return value as T;
}

const windowsCopyButton = '<button id="copy-link" class="button secondary" type="button">Copy Windows host link</button>';
const windowsCopyFeedback = `
  <label id="manual-copy" class="manual-copy" hidden>One-use Windows host link
    <input id="manual-link" type="text" readonly autocomplete="off" spellcheck="false">
  </label>
  <p id="copy-status" class="notice" role="status" hidden></p>`;

export const hostLinkActions = `
  <div class="actions">
    <a id="host-link" class="button secondary" target="_blank" rel="noopener noreferrer">Open test host</a>
    ${windowsCopyButton}
  </div>
  ${windowsCopyFeedback}`;

export const windowsCopyAction = `${windowsCopyButton}${windowsCopyFeedback}`;

export function bindHostLink(includeBrowserLink = true) {
  return bindInviteLink({ link: includeBrowserLink ? 'host-link' : undefined, button: 'copy-link', manual: 'manual-link',
    wrapper: 'manual-copy', status: 'copy-status', name: 'Windows host' });
}

export function bindInviteLink(ids: { link?: string; button: string; manual: string; wrapper: string; status: string; name: string }) {
  const link = ids.link ? element<HTMLAnchorElement>(ids.link) : undefined;
  const button = element<HTMLButtonElement>(ids.button);
  const manual = element<HTMLInputElement>(ids.manual);
  const wrapper = element(ids.wrapper);
  const status = element(ids.status);
  let currentHref: string | undefined;
  button.addEventListener('click', async () => {
    const href = currentHref;
    if (!href) return;
    status.hidden = false;
    try {
      await navigator.clipboard.writeText(href);
      if (currentHref === href) status.textContent = `${ids.name} link copied.`;
    } catch {
      if (currentHref !== href) return;
      wrapper.hidden = false;
      manual.value = href;
      manual.focus();
      manual.select();
      status.textContent = 'Copy the selected link.';
    }
  });

  return {
    show(href: string) {
      currentHref = href;
      if (link) link.href = href;
      button.disabled = false;
    },
    clear() {
      currentHref = undefined;
      link?.removeAttribute('href');
      button.disabled = true;
      manual.value = '';
      wrapper.hidden = true;
      status.hidden = true;
      status.textContent = '';
    },
  };
}
