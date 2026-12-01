class LdapAuthLink extends HTMLElement {
  constructor() {
    super();
    this._hass = null;
    this._built = false;
  }

  set hass(value) {
    this._hass = value;
    if (!this._built) {
      this._built = true;
      this.#load();
    }
  }

  async #load() {
    this.replaceChildren();
    const heading = document.createElement("h1");
    heading.id = "ldap-auth-link-title";
    heading.textContent = "Link directory account";
    this.append(heading);
    const intro = document.createElement("div");
    intro.id = "ldap-auth-link-intro";
    this.append(intro);
    try {
      const payload = await this._hass.callApi("GET", "ldap_auth/link");
      for (const line of String(payload.intro || "").split("\n")) {
        if (!line.trim()) {
          continue;
        }
        const paragraph = document.createElement("p");
        paragraph.textContent = line;
        intro.append(paragraph);
      }
    } catch (error) {
      const paragraph = document.createElement("p");
      paragraph.textContent = "The link page could not be loaded.";
      intro.append(paragraph);
    }
    this.append(this.#form());
  }

  #form() {
    const form = document.createElement("form");
    form.method = "post";
    form.action = "/api/ldap_auth/link";
    form.setAttribute("aria-labelledby", "ldap-auth-link-title");

    const usernameField = this.#field({
      id: "ldap-auth-username",
      name: "username",
      label: "Directory username",
      type: "text",
      autocomplete: "username",
      enterkeyhint: "next",
    });
    const passwordField = this.#field({
      id: "ldap-auth-password",
      name: "password",
      label: "Directory password",
      type: "password",
      autocomplete: "current-password",
      enterkeyhint: "done",
    });
    form.append(usernameField.wrap, passwordField.wrap);

    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.id = "ldap-auth-show-password";
    toggle.setAttribute("aria-pressed", "false");
    toggle.setAttribute("aria-describedby", "ldap-auth-show-warning");
    toggle.textContent = "Show password";
    const warning = document.createElement("span");
    warning.id = "ldap-auth-show-warning";
    warning.className = "ldap-auth-visually-hidden";
    warning.textContent = "Warning: this will display your password on the screen.";
    passwordField.wrap.append(warning, toggle);
    toggle.addEventListener("click", () => {
      const shown = passwordField.input.type === "text";
      passwordField.input.type = shown ? "password" : "text";
      toggle.textContent = shown ? "Show password" : "Hide password";
      toggle.setAttribute("aria-pressed", shown ? "false" : "true");
    });

    const status = document.createElement("p");
    status.id = "ldap-auth-status";
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    form.append(status);

    const submit = document.createElement("button");
    submit.type = "submit";
    submit.textContent = "Link account";
    form.append(submit);

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      status.textContent = "";
      usernameField.input.removeAttribute("aria-invalid");
      passwordField.input.removeAttribute("aria-invalid");
      submit.disabled = true;
      try {
        await this._hass.callApi("POST", "ldap_auth/link", {
          username: usernameField.input.value,
          password: passwordField.input.value,
        });
        status.textContent = "Directory account linked.";
        passwordField.input.value = "";
      } catch (error) {
        const message =
          (error && error.body && error.body.message) ||
          "That directory username or password was not accepted, or the account is not in a configured group.";
        status.textContent = message;
        usernameField.input.setAttribute("aria-invalid", "true");
        usernameField.input.setAttribute("aria-describedby", "ldap-auth-status");
        usernameField.input.focus();
      } finally {
        submit.disabled = false;
      }
    });

    const style = document.createElement("style");
    style.textContent = `
      ldap-auth-link { display: block; padding: 1rem; max-width: 36rem; color: var(--primary-text-color); }
      ldap-auth-link h1 { font-size: 1.4rem; font-weight: 500; }
      ldap-auth-link .ldap-auth-field { display: flex; flex-direction: column; align-items: flex-start; gap: 0.25rem; margin-block-end: 1.5rem; }
      ldap-auth-link label { padding-block: 0.25rem; }
      ldap-auth-link input { font: inherit; font-size: max(1rem, 1em); padding: 0.75rem; min-height: 48px; box-sizing: border-box; width: 100%; color: var(--primary-text-color); background: var(--card-background-color); border: 1px solid var(--divider-color, #767676); }
      ldap-auth-link input:focus-visible, ldap-auth-link button:focus-visible { outline: 3px solid var(--primary-color, #0b57d0); outline-offset: 2px; }
      ldap-auth-link button { min-height: 48px; margin-inline-end: 0.5rem; }
      ldap-auth-link .ldap-auth-visually-hidden { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; border: 0; }
    `;
    this.append(style);
    return form;
  }

  #field(spec) {
    const wrap = document.createElement("div");
    wrap.className = "ldap-auth-field";
    const label = document.createElement("label");
    label.htmlFor = spec.id;
    label.textContent = spec.label;
    const input = document.createElement("input");
    input.id = spec.id;
    input.name = spec.name;
    input.type = spec.type;
    input.autocomplete = spec.autocomplete;
    input.required = true;
    input.enterKeyHint = spec.enterkeyhint;
    if (spec.type === "text") {
      input.spellcheck = false;
      input.autocapitalize = "none";
      input.autocorrect = "off";
    }
    wrap.append(label, input);
    return { wrap, input };
  }
}

customElements.define("ldap-auth-link", LdapAuthLink);
