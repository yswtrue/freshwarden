/**
 * Browser built-in password manager suppression via privacy.services.passwordSavingEnabled.
 */

function callSettingApi(setting, method, arg, ext) {
  return new Promise((resolve, reject) => {
    const fn = setting?.[method];
    if (typeof fn !== "function") {
      reject(new Error(`privacy setting API missing ${method}`));
      return;
    }
    let settled = false;
    const done = (value) => {
      if (!settled) {
        settled = true;
        resolve(value);
      }
    };
    const fail = (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };
    try {
      const maybePromise = fn.call(setting, arg, (result) => {
        const lastErr = ext?.runtime?.lastError;
        if (lastErr) {
          fail(new Error(lastErr.message || String(lastErr)));
          return;
        }
        done(result);
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(done, fail);
      }
    } catch (err) {
      fail(err);
    }
  });
}

function getPasswordSavingSetting(ext) {
  return ext?.privacy?.services?.passwordSavingEnabled ?? null;
}

export async function getDefaultPasswordManagerState(ext) {
  const setting = getPasswordSavingSetting(ext);
  if (!setting || typeof setting.get !== "function") {
    return {
      supported: false,
      enabled: false,
      controllable: false,
      levelOfControl: "not_controllable",
    };
  }
  try {
    const details = await callSettingApi(setting, "get", {}, ext);
    const levelOfControl =
      typeof details?.levelOfControl === "string"
        ? details.levelOfControl
        : "not_controllable";
    const controllable =
      levelOfControl === "controllable_by_this_extension" ||
      levelOfControl === "controlled_by_this_extension";
    const enabled =
      levelOfControl === "controlled_by_this_extension" &&
      details?.value === false;
    return { supported: true, enabled, controllable, levelOfControl };
  } catch {
    return {
      supported: false,
      enabled: false,
      controllable: false,
      levelOfControl: "not_controllable",
    };
  }
}

export async function setDefaultPasswordManager(ext, enabled) {
  const setting = getPasswordSavingSetting(ext);
  if (!setting) {
    return {
      supported: false,
      enabled: false,
      controllable: false,
      levelOfControl: "not_controllable",
    };
  }
  const current = await getDefaultPasswordManagerState(ext);
  if (!current.supported || !current.controllable) {
    return current;
  }
  try {
    if (enabled) {
      await callSettingApi(setting, "set", { value: false }, ext);
    } else {
      await callSettingApi(setting, "clear", {}, ext);
    }
  } catch {
    return current;
  }
  return getDefaultPasswordManagerState(ext);
}
