$:.unshift(File.expand_path(File.join(File.dirname(__FILE__), "lib")))
require "geminabox"
require "rack/auth/basic"
require "rack/request"

class GeminaboxProtectedRoutes
  # Write requests to these paths stay open so a user can log in and out.
  OPEN_WRITE_PATHS = %w[/login /logout].freeze
  # GET routes that change state or rebuild data. Add any new one here.
  PROTECTED_GET_PATH = %r{\A/(upload|reindex)/?\z}
  # Rebuilds the whole index. Needs admin Basic credentials, not a session,
  # because a cross-site link sends the SameSite=Lax cookie on a top-level GET.
  BASIC_ONLY_PATH = %r{\A/reindex/?\z}

  def initialize(app, username:, password:)
    @app = app
    @username = username
    @password = password
  end

  def call(env)
    request = Rack::Request.new(env)
    path = normalized_path(request)
    return @app.call(env) unless protected_request?(request, path)

    ip = Geminabox::IpWhitelist.client_ip(env)
    if (seconds = Geminabox::LoginThrottle.retry_after(ip))
      return Geminabox::LoginThrottle.too_many_response(ip, seconds)
    end

    # Admin Basic credentials come first. A match sets REMOTE_USER, which lets
    # a CLI client skip the CSRF token even when a session cookie is present.
    return @app.call(env) if authorized?(env)

    auth = Rack::Auth::Basic::Request.new(env)
    # A failed Basic login is refused even with a session. Fail closed.
    basic_failed = auth.provided? && auth.basic?
    # The /login form sets the session flag for the admin account only.
    return @app.call(env) if logged_in?(env) && !basic_only?(path) && !basic_failed

    # A request without credentials is a client asking for the challenge,
    # not a failed login.
    Geminabox::LoginThrottle.record_failure(ip) if auth.provided?
    unauthorized_response
  end

  private

  # Sinatra decodes percent-encoding before it routes, so match the decoded
  # path. Backslashes count as "/". Resolve "." and ".." segments and collapse
  # repeated slashes without touching the filesystem. Rack::Protection's
  # PathTraversal does the same before this guard, and this method does not
  # depend on it. Returns nil for a path that does not decode or holds a NUL
  # byte. The caller treats nil as protected.
  def normalized_path(request)
    path = Rack::Utils.unescape_path(request.path_info).tr("\\", "/")
    return nil if path.include?("\0")

    segments = []
    path.split("/").each do |segment|
      next if segment.empty? || segment == "."

      segment == ".." ? segments.pop : segments << segment
    end
    normalized = "/#{segments.join("/")}"
    normalized += "/" if segments.any? && path.match?(%r{/\.{0,2}\z})
    normalized
  rescue ArgumentError, EncodingError
    nil
  end

  # Sinatra runs the GET route for HEAD, so HEAD counts as GET.
  def effective_method(request)
    method = request.request_method
    method == "HEAD" ? "GET" : method
  end

  # Deny by default. Any method except GET and OPTIONS needs credentials,
  # whatever the path. A GET needs them only on the state-changing routes.
  def protected_request?(request, path)
    return true if path.nil?

    case effective_method(request)
    when "OPTIONS" then false
    when "GET" then path.match?(PROTECTED_GET_PATH)
    else !OPEN_WRITE_PATHS.include?(path)
    end
  end

  def basic_only?(path)
    !path.nil? && path.match?(BASIC_ONLY_PATH)
  end

  def logged_in?(env)
    Geminabox::LoginSession.active?(env["rack.session"])
  end

  def authorized?(env)
    auth = Rack::Auth::Basic::Request.new(env)
    if auth.provided? && auth.basic? && credentials_match?(*auth.credentials)
      env["REMOTE_USER"] = @username
      true
    else
      false
    end
  end

  def credentials_match?(username, password)
    user_ok = Rack::Utils.secure_compare(username.to_s, @username)
    pass_ok = Rack::Utils.secure_compare(password.to_s, @password)
    user_ok && pass_ok
  end

  def unauthorized_response
    [
      401,
      { "www-authenticate" => 'Basic realm="Restricted Area"' },
      ["Authorization Required"]
    ]
  end
end

Geminabox.data = ENV.fetch("GEMINABOX_DATA", "/data")

username = ENV["ADMIN_USER"]
password = ENV["ADMIN_PASS"]
session_secret = ENV["SESSION_SECRET"].to_s

if username.to_s.empty? || password.to_s.empty?
  raise "ADMIN_USER and ADMIN_PASS must be set for protected routes."
end

if session_secret.length < 64
  raise "SESSION_SECRET must be set to at least 64 characters. Generate one with: openssl rand -hex 64"
end

# Browsers send a Secure cookie over HTTPS only. rack-session then skips
# the cookie unless the request is HTTPS (HTTPS=on or X-Forwarded-Proto:
# https from the proxy), so an HTTP-only deployment must set this to false.
secure_cookie_default = ENV["RACK_ENV"] == "production"
secure_cookie =
  case ENV.fetch("GEMINABOX_SECURE_COOKIE", "").strip.downcase
  when "true", "1" then true
  when "false", "0" then false
  when "" then secure_cookie_default
  else
    warn "[geminabox] GEMINABOX_SECURE_COOKIE=#{ENV["GEMINABOX_SECURE_COOKIE"].inspect} " \
         "not recognized; use true or false. Using #{secure_cookie_default}."
    secure_cookie_default
  end

# Order matters.
# 1. The session comes first, so every layer below reads the cookie.
# 2. Rack::Protection comes before the guard. Its PathTraversal layer cleans
#    PATH_INFO, and the guard must match the path Sinatra routes.
# 3. The guard sets REMOTE_USER after an admin Basic match.
# 4. AuthenticityToken comes last. Its allow_if reads REMOTE_USER.
use Rack::Session::Cookie,
    key: "geminabox.session",
    secret: session_secret,
    same_site: :lax,
    httponly: true,
    secure: secure_cookie,
    expire_after: 1000 # sec
use Rack::Protection
use GeminaboxProtectedRoutes, username: username, password: password
# Browser forms carry a session token. CLI clients (gem push, gem inabox,
# bundler) send admin Basic credentials and no session, so they skip it.
# Only GeminaboxProtectedRoutes sets REMOTE_USER, and only after the admin
# credentials match. A client cannot set it, because request headers arrive
# as HTTP_* keys. A bare Authorization header does not skip the token.
# Rack::Protection's Origin check above still covers cross-site browser
# requests that carry cached Basic credentials.
use Rack::Protection::AuthenticityToken,
    allow_if: ->(env) { env["REMOTE_USER"] && env.key?("HTTP_AUTHORIZATION") }

run Geminabox::Server
