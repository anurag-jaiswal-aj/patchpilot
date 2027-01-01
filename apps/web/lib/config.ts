const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const TOKEN_STORAGE_KEY = "patchpilot_api_token";

export function getApiBaseUrl(): string {
  const raw = process.env.NEXT_PUBLIC_API_BASE_URL?.trim();
  const base = raw && raw.length > 0 ? raw : DEFAULT_API_BASE_URL;
  return base.replace(/\/+$/, "");
}

export function getStoredApiToken(): string {
  if (typeof window === "undefined") {
    return "";
  }
  return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
}

export function setStoredApiToken(token: string): void {
  if (typeof window === "undefined") {
    return;
  }
  const trimmed = token.trim();
  if (trimmed.length === 0) {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } else {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
  }
}
