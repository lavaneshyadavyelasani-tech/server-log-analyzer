"""Login / session handling for the Server Log Analyser (pure Streamlit)."""
import hmac
import time

import streamlit as st

MAX_ATTEMPTS = 5
LOCK_SECONDS = 60
DEMO_USERS = {"admin": "admin123"}


def _load_users() -> tuple[dict[str, str], bool]:
    """Return (users, using_demo). Reads [users] from .streamlit/secrets.toml."""
    try:
        users = {str(k): str(v) for k, v in dict(st.secrets["users"]).items()}
        if users:
            return users, False
    except Exception:
        pass
    return dict(DEMO_USERS), True


def _check(username: str, password: str, users: dict[str, str]) -> bool:
    expected = users.get(username.strip())
    if expected is None:
        # Compare against a dummy value so timing does not reveal valid usernames.
        hmac.compare_digest(password.encode(), b"dummy-value")
        return False
    return hmac.compare_digest(password.encode(), expected.encode())


def is_logged_in() -> bool:
    return bool(st.session_state.get("auth_user"))


def current_user() -> str:
    return st.session_state.get("auth_user", "")


def logout() -> None:
    for key in ("auth_user", "attempts", "locked_until"):
        st.session_state.pop(key, None)


def login_page() -> None:
    """Render the login screen. Calls st.rerun() on success."""
    users, using_demo = _load_users()
    st.session_state.setdefault("attempts", 0)
    st.session_state.setdefault("locked_until", 0.0)

    _, centre, _ = st.columns([1, 1.3, 1])
    with centre:
        st.write("")
        st.write("")
        with st.container(border=True):
            st.title("🛡️ Log Analyser")
            st.caption("Server Log Analyser · Python Hackathon A.Y. 2026-27")
            st.subheader("Sign in")

            remaining_lock = st.session_state["locked_until"] - time.time()
            locked = remaining_lock > 0

            with st.form("login_form", clear_on_submit=False):
                username = st.text_input("Username", placeholder="Enter your username")
                password = st.text_input(
                    "Password", type="password", placeholder="Enter your password"
                )
                submitted = st.form_submit_button(
                    "Sign in", type="primary", width="stretch", disabled=locked
                )

            if locked:
                st.error(f"Too many failed attempts. Try again in {int(remaining_lock) + 1}s.")
            elif submitted:
                if not username or not password:
                    st.warning("Please enter both username and password.")
                elif _check(username, password, users):
                    st.session_state["auth_user"] = username.strip()
                    st.session_state["attempts"] = 0
                    st.rerun()
                else:
                    st.session_state["attempts"] += 1
                    left = MAX_ATTEMPTS - st.session_state["attempts"]
                    if left <= 0:
                        st.session_state["locked_until"] = time.time() + LOCK_SECONDS
                        st.session_state["attempts"] = 0
                        st.error(f"Account locked for {LOCK_SECONDS} seconds.")
                    else:
                        st.error(f"Invalid credentials. {left} attempt(s) left.")

            if using_demo:
                st.info("Demo mode — username: **admin** · password: **admin123**")
                st.caption("Add a `[users]` section in `.streamlit/secrets.toml` to set your own.")
