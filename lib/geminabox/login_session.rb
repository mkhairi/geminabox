# frozen_string_literal: true

module Geminabox
  # The admin login state in the signed session cookie. The cookie holds no
  # server-side expiry, so a copied cookie would stay valid until
  # SESSION_SECRET changes. This module stores login and last-seen times in
  # the session and rejects a session past either limit.
  #
  # GEMINABOX_SESSION_IDLE_SECONDS (default 1000) ends a session with no
  # request for that long. GEMINABOX_SESSION_MAX_SECONDS (default 43200,
  # 12 hours) ends any session that old, active or not.
  module LoginSession
    DEFAULT_IDLE_SECONDS = 1000
    DEFAULT_MAX_SECONDS = 43_200

    module_function

    def start(session, username)
      t = now
      session[:logged_in] = true
      session[:username] = username
      session[:logged_in_at] = t
      session[:seen_at] = t
    end

    # Whether the session holds a live login. A live one gets its seen_at
    # refreshed. An expired or malformed one is cleared, so it fails closed.
    def active?(session)
      return false unless session.respond_to?(:[]) && session[:logged_in] == true

      started = session[:logged_in_at]
      seen = session[:seen_at]
      t = now
      unless started.is_a?(Integer) && seen.is_a?(Integer) &&
             t - started < max_seconds && t - seen < idle_seconds
        session.clear
        return false
      end

      session[:seen_at] = t
      true
    end

    def idle_seconds
      positive_env("GEMINABOX_SESSION_IDLE_SECONDS", DEFAULT_IDLE_SECONDS)
    end

    def max_seconds
      positive_env("GEMINABOX_SESSION_MAX_SECONDS", DEFAULT_MAX_SECONDS)
    end

    def now
      Time.now.to_i
    end

    def positive_env(name, default)
      value = Integer(ENV.fetch(name, ""), exception: false)
      value&.positive? ? value : default
    end
  end
end
