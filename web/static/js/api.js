// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

// Client for the local JSON API.
//
// The session token arrives in the URL fragment (#token=…), which browsers
// never send to the server. It is moved into sessionStorage (scoped to this
// tab) and removed from the address bar so that it does not end up in
// bookmarks, screenshots or the browser history.

import { t } from "./i18n.js";

const TOKEN_KEY = "stx-token";

function initToken() {
  const match = /(?:^#|&)token=([0-9a-f]{16,128})/i.exec(location.hash);
  if (match) {
    sessionStorage.setItem(TOKEN_KEY, match[1]);
    // Optional deep link to a view: #token=…&view=sign
    const view = /[#&]view=([a-z]+)/.exec(location.hash);
    history.replaceState(null, "", `${location.pathname}${location.search}#/${view ? view[1] : "editor"}`);
  }
  return sessionStorage.getItem(TOKEN_KEY) || "";
}

const token = initToken();

/** Error for failed requests; message is the server's explanation. */
export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** True if the page was opened with a plausible session token. */
export function hasToken() {
  return token.length > 0;
}

async function request(method, path, body, asBlob = false) {
  const headers = { Authorization: `Bearer ${token}` };
  const init = { method, headers, cache: "no-store", credentials: "omit" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError(t("common.errors.unreachable"), 0);
  }
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.error) message = data.error;
    } catch { /* the error body is not JSON */ }
    throw new ApiError(message, res.status);
  }
  return asBlob ? res.blob() : res.json();
}

export const api = {
  get: (path) => request("GET", path),
  post: (path, body) => request("POST", path, body),
  postBlob: (path, body) => request("POST", path, body, true),
};
