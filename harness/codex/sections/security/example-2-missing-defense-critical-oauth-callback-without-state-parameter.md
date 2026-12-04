<!-- source-sha256: 145d45314d7e630168f273adff06c9f683d170ed78a069b036a421868cd841a2 -->
### Example 2 — Missing-defense Critical: OAuth callback without `state` parameter

```markdown
# Vulnerability 2: [OAuth state missing]: `app/Http/Controllers/Auth/OAuthController.php:67`

* **Severity**: Critical
* **Confidence**: 9/10
* **Category**: oauth_csrf_account_linking
* **sink_kind**: oauth_state_missing
* **root_cause_family**: authz
* **cwe**: CWE-352, CWE-1275
* **enclosing_symbol**: OAuthController::callback
* **sink_snippet**: |
    public function callback(Request $var_1)
    {
        $code = $var_1->input('code');
        $token = $this->oauth->exchangeCode($code);
        $this->linkAccount(auth()->user(), $token);
    }
* **Description**: The OAuth callback accepts `code` from the provider but does not validate the `state` parameter issued in the initiate step. Account linking binds the external identity to the current session without confirming that the initiator of the initiate step and the initiator of the callback step are the same user.
* **Attack precondition chain**: no state/nonce binding between initiate and callback → attacker initiates the OAuth flow with their provider account, receives their `code` → the callback accepts a `code` that was not issued for the current session → a callback URL carrying that code is opened by a signed-in victim → the callback processes someone else's `code` in the victim's authorized session → the external account behind that `code` is linked to the signed-in user's account → that external account then gives access to the user's account in the application.
* **Trigger condition**: a logged-in user opens a callback URL that carries an authorization code obtained by someone else; nothing ties the callback to the session that started the flow.
* **Impact**: full account takeover of any application user who clicks the phishing link in an authorized session. UI:R, but Scope:Changed (external account ↔ internal account) — Critical.
* **Recommendation**: at the initiate step generate `state = bin2hex(random_bytes(32))`, put it in the session (`session(['oauth_state' => $state])`), pass it to the provider. At the callback — `if (! hash_equals(session('oauth_state'), $request->input('state'))) abort(403)` + `session()->forget('oauth_state')`. Additionally — PKCE (`code_challenge` + `code_verifier`) for public clients.
* **Discovered via**: checklist:checklists/core/auth.md
```

