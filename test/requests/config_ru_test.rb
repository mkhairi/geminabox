require_relative '../test_helper'
require 'minitest'
require 'minitest/mock'
require 'bcrypt'
require 'fileutils'
require 'rack/test'
require 'rack/builder'
require 'nokogiri'

# config.ru wires signed cookie sessions, the CSRF token check, and the data
# directory. These tests boot the real file.
class ConfigRuTest < Minitest::Test
  include Rack::Test::Methods

  CONFIG_RU = File.expand_path("../../config.ru", __dir__)
  ENV_KEYS = %w[ADMIN_USER ADMIN_PASS SESSION_SECRET GEMINABOX_DATA GEMINABOX_IP_WHITELIST
                GEMINABOX_AUTH_MAX_FAILURES GEMINABOX_SECURE_COOKIE RACK_ENV].freeze
  OUTSIDE_IP = "198.51.100.30".freeze

  def setup
    clean_data_dir
    @data_backup = Geminabox.data
    @env_backup = ENV.to_h.slice(*ENV_KEYS)
    ENV["ADMIN_USER"] = "admin"
    ENV["ADMIN_PASS"] = "secret"
    ENV["SESSION_SECRET"] = "s" * 64
    ENV["GEMINABOX_DATA"] = @data_backup
    ENV.delete("GEMINABOX_IP_WHITELIST")
    ENV.delete("GEMINABOX_SECURE_COOKIE")
    ENV.delete("RACK_ENV")
  end

  def teardown
    ENV_KEYS.each { |key| ENV.delete(key) }
    @env_backup.each { |key, value| ENV[key] = value }
    Geminabox.data = @data_backup
  end

  def boot
    app = Rack::Builder.parse_file(CONFIG_RU)
    app.is_a?(Array) ? app.first : app
  end

  def app
    @app ||= boot
  end

  def login_token
    get "/login", {}, "REMOTE_ADDR" => OUTSIDE_IP
    Nokogiri::HTML(last_response.body).at_css("input[name=authenticity_token]")["value"]
  end

  test "boot refuses a missing SESSION_SECRET" do
    ENV.delete("SESSION_SECRET")
    error = assert_raises(RuntimeError) { boot }
    assert_match(/SESSION_SECRET/, error.message)
  end

  test "boot refuses a SESSION_SECRET shorter than 64 characters" do
    ENV["SESSION_SECRET"] = "short"
    assert_raises(RuntimeError) { boot }
  end

  test "GEMINABOX_DATA sets the data directory" do
    ENV["GEMINABOX_DATA"] = "/tmp/geminabox-config-ru-test"
    boot
    assert_equal "/tmp/geminabox-config-ru-test", Geminabox.data
  end

  test "failed Basic auth on push routes is throttled" do
    ENV["GEMINABOX_AUTH_MAX_FAILURES"] = "2"
    basic_authorize "admin", "wrong"
    2.times { post "/api/v1/gems", "x", "REMOTE_ADDR" => OUTSIDE_IP }
    assert_equal 401, last_response.status

    basic_authorize "admin", "secret"
    post "/api/v1/gems", "x", "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 429, last_response.status
  end

  test "login without a CSRF token is refused" do
    post "/login", { username: "admin", password: "secret" }, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 403, last_response.status
  end

  test "login with the form's CSRF token succeeds and the session persists" do
    token = login_token
    post "/login", { username: "admin", password: "secret", authenticity_token: token },
         "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.redirect?
    assert_match(/geminabox\.session=.*samesite=lax/i, last_response.headers["set-cookie"])

    get "/", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.ok?
  end

  test "a whitelisted IP cannot reindex, and admin Basic auth can" do
    ENV["GEMINABOX_IP_WHITELIST"] = OUTSIDE_IP
    get "/reindex", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status

    basic_authorize "admin", "secret"
    get "/reindex", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.redirect?
  end

  test "a whitelisted IP sees no upload or delete buttons, and a logged-in user does" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    ENV["GEMINABOX_IP_WHITELIST"] = OUTSIDE_IP
    get "/", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.ok?
    refute_includes last_response.body, "delete-form"
    refute_match(%r{href="[^"]*/upload"}, last_response.body)

    token = login_token
    post "/login", { username: "admin", password: "secret", authenticity_token: token }, "REMOTE_ADDR" => OUTSIDE_IP
    get "/", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_includes last_response.body, "delete-form"
    assert_match(%r{href="[^"]*/upload"}, last_response.body)
  end

  def log_in
    token = login_token
    post "/login", { username: "admin", password: "secret", authenticity_token: token },
         "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.redirect?, "login failed: #{last_response.status}"
    token
  end

  test "a logged-in admin opens the upload page without Basic auth" do
    log_in
    get "/upload", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 200, last_response.status
  end

  test "a logged-in admin deletes a gem from the UI without Basic auth" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    token = log_in
    post "/gems/foo-1.2.3.gem", { _method: "DELETE", authenticity_token: token },
         "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.redirect?, "expected redirect, got #{last_response.status}"
    refute File.exist?(File.join(Geminabox.data, "gems", "foo-1.2.3.gem"))
  end

  test "a logged-in admin's delete without a CSRF token is refused" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    log_in
    post "/gems/foo-1.2.3.gem", { _method: "DELETE" }, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 403, last_response.status
    assert File.exist?(File.join(Geminabox.data, "gems", "foo-1.2.3.gem"))
  end

  test "a whitelisted IP without a session still gets 401 on upload" do
    ENV["GEMINABOX_IP_WHITELIST"] = OUTSIDE_IP
    get "/upload", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status
    assert_equal 'Basic realm="Restricted Area"', last_response.headers["www-authenticate"]
  end

  def gem_file_path
    File.join(Geminabox.data, "gems", "foo-1.2.3.gem")
  end

  def whitelist_outside_ip
    ENV["GEMINABOX_IP_WHITELIST"] = OUTSIDE_IP
  end

  def refuse_reindex(&block)
    Geminabox::Server.stub(:reindex, ->(*) { flunk "reindex ran" }, &block)
  end

  def assert_no_gems_stored
    assert_empty Dir.glob(File.join(Geminabox.data, "gems", "*.gem"))
  end

  test "a whitelisted IP cannot reindex with HEAD" do
    whitelist_outside_ip
    refuse_reindex { head "/reindex", {}, "REMOTE_ADDR" => OUTSIDE_IP }
    assert_equal 401, last_response.status
  end

  test "a whitelisted IP cannot reindex through a percent-encoded path" do
    whitelist_outside_ip
    refuse_reindex { get "/%72eindex", {}, "REMOTE_ADDR" => OUTSIDE_IP }
    assert_equal 401, last_response.status
  end

  test "a whitelisted IP cannot reindex through dot segments" do
    whitelist_outside_ip
    refuse_reindex do
      ["/./reindex", "/x/../reindex", "/%2e/reindex", "/%2E/reindex", "/x/..%2freindex"].each do |path|
        get path, {}, "REMOTE_ADDR" => OUTSIDE_IP
        assert_equal 401, last_response.status, "GET #{path}"
      end
    end
  end

  test "a whitelisted IP cannot reindex with HEAD through dot segments" do
    whitelist_outside_ip
    refuse_reindex { head "/./reindex", {}, "REMOTE_ADDR" => OUTSIDE_IP }
    assert_equal 401, last_response.status
  end

  test "a whitelisted IP cannot delete a gem through a percent-encoded path" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    whitelist_outside_ip
    header "Authorization", "x"
    delete "/gems/foo-1.2.3%2Egem", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status
    assert File.exist?(gem_file_path)
  end

  test "a whitelisted IP cannot upload through a percent-encoded path" do
    whitelist_outside_ip
    header "Authorization", "x"
    post "/%75pload", "not a gem", "REMOTE_ADDR" => OUTSIDE_IP, "CONTENT_TYPE" => "application/octet-stream"
    assert_equal 401, last_response.status
    assert_no_gems_stored
  end

  test "a whitelisted IP cannot push through a percent-encoded path" do
    whitelist_outside_ip
    header "Authorization", "x"
    post "/api/v1/%67ems", "not a gem", "REMOTE_ADDR" => OUTSIDE_IP, "CONTENT_TYPE" => "application/octet-stream"
    assert_equal 401, last_response.status
    assert_no_gems_stored
  end

  test "a whitelisted IP cannot yank through a percent-encoded path" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    whitelist_outside_ip
    header "Authorization", "x"
    delete "/api/v1/gems/%79ank", { gem_name: "foo", version: "1.2.3" }, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status
    assert File.exist?(gem_file_path)
  end

  test "a logged-in admin's delete with a junk Authorization header and no CSRF token is refused" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    log_in
    header "Authorization", "x"
    post "/gems/foo-1.2.3.gem", { _method: "DELETE" }, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 403, last_response.status
    assert File.exist?(gem_file_path)
  end

  test "reindex needs admin Basic auth, and a session alone is refused" do
    log_in
    refuse_reindex { get "/reindex", {}, "REMOTE_ADDR" => OUTSIDE_IP }
    assert_equal 401, last_response.status

    basic_authorize "admin", "secret"
    get "/reindex", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert last_response.redirect?
  end

  test "a session idle past the limit cannot upload, even with a valid CSRF token" do
    whitelist_outside_ip
    log_in
    get "/upload", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 200, last_response.status
    token = Nokogiri::HTML(last_response.body).at_css("input[name=authenticity_token]")["value"]

    Geminabox::LoginSession.stub(:now, Time.now.to_i + 1001) do
      post "/upload",
           { authenticity_token: token,
             file: Rack::Test::UploadedFile.new(GemFactory.gem_file(:example), "application/octet-stream", true) },
           "REMOTE_ADDR" => OUTSIDE_IP
    end
    assert_equal 401, last_response.status
    assert_no_gems_stored
  end

  test "a whitelisted IP can still browse and download" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    whitelist_outside_ip
    ["/", "/gems/foo", "/gems/foo-1.2.3.gem"].each do |path|
      get path, {}, "REMOTE_ADDR" => OUTSIDE_IP
      assert_equal 200, last_response.status, "GET #{path}"
    end
  end

  def write_htpasswd(lines)
    path = File.join(Geminabox.data, "config", "htpasswd")
    FileUtils.mkdir_p(File.dirname(path))
    File.write(path, lines.join("\n") + "\n")
    # Bump mtime so the reload check sees a change within the same second.
    File.utime(Time.now, Time.now + rand(1..1000), path)
  end

  # htpasswd -B writes $2y$. The bcrypt gem writes $2a$ for the same hash.
  def htpasswd_line(user, password)
    "#{user}:#{BCrypt::Password.create(password, cost: BCrypt::Engine::MIN_COST).sub(/\A\$2a\$/, '$2y$')}"
  end

  test "a session plus valid admin Basic credentials skips the CSRF token" do
    log_in
    basic_authorize "admin", "secret"
    post "/api/v1/gems", "not a gem", "REMOTE_ADDR" => OUTSIDE_IP, "CONTENT_TYPE" => "application/octet-stream"
    refute_equal 403, last_response.status
  end

  test "a session plus wrong admin Basic credentials is refused" do
    inject_gems { |builder| builder.gem "foo", version: "1.2.3" }
    token = log_in
    basic_authorize "admin", "wrong"
    post "/gems/foo-1.2.3.gem", { _method: "DELETE", authenticity_token: token }, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status
    assert File.exist?(gem_file_path)
  end

  test "a whitelisted IP gets 401 on upload with PUT, PATCH, and PROPFIND" do
    whitelist_outside_ip
    put "/upload", "x", "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status, "PUT"
    patch "/upload", "x", "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status, "PATCH"
    custom_request "PROPFIND", "/upload", {}, "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status, "PROPFIND"
  end

  test "a method override header does not turn a POST into a GET for the guard" do
    whitelist_outside_ip
    header "X-HTTP-Method-Override", "GET"
    post "/upload", "x", "REMOTE_ADDR" => OUTSIDE_IP
    assert_equal 401, last_response.status
  end

  test "a POST to a path with a NUL byte or an invalid encoding gets 401" do
    whitelist_outside_ip
    ["/upload%00", "/%ff"].each do |path|
      post path, "x", "REMOTE_ADDR" => OUTSIDE_IP
      assert_equal 401, last_response.status, "POST #{path}"
    end
  end

  test "a whitelisted IP cannot reindex through a backslash path" do
    whitelist_outside_ip
    refuse_reindex { get "/", {}, "REMOTE_ADDR" => OUTSIDE_IP, "PATH_INFO" => "\\reindex" }
    assert_equal 401, last_response.status
  end

  test "an htpasswd user cannot push a gem" do
    write_htpasswd([htpasswd_line("alice", "pw-alice")])
    basic_authorize "alice", "pw-alice"
    post "/api/v1/gems", "not a gem", "REMOTE_ADDR" => OUTSIDE_IP, "CONTENT_TYPE" => "application/octet-stream"
    assert_equal 401, last_response.status
    assert_no_gems_stored
  end

  test "CLI clients with Basic auth skip the CSRF token" do
    basic_authorize "admin", "secret"
    post "/api/v1/gems", "not a gem", "REMOTE_ADDR" => OUTSIDE_IP, "CONTENT_TYPE" => "application/octet-stream"
    refute_equal 403, last_response.status
  end

  test "GEMINABOX_SECURE_COOKIE=true marks the session cookie Secure over HTTPS" do
    ENV["GEMINABOX_SECURE_COOKIE"] = "true"
    get "/login", {}, "REMOTE_ADDR" => OUTSIDE_IP, "HTTPS" => "on"
    assert_match(/geminabox\.session=[^\n]*;\s*secure/i, last_response.headers["set-cookie"].to_s)
  end

  test "a Secure session cookie is not sent over plain HTTP" do
    ENV["GEMINABOX_SECURE_COOKIE"] = "true"
    get "/login", {}, "REMOTE_ADDR" => OUTSIDE_IP
    refute_match(/geminabox\.session=/, last_response.headers["set-cookie"].to_s)
  end

  test "the proxy's X-Forwarded-Proto counts as HTTPS" do
    ENV["GEMINABOX_SECURE_COOKIE"] = "true"
    get "/login", {}, "REMOTE_ADDR" => OUTSIDE_IP, "HTTP_X_FORWARDED_PROTO" => "https"
    assert_match(/geminabox\.session=[^\n]*;\s*secure/i, last_response.headers["set-cookie"].to_s)
  end

  test "RACK_ENV=production defaults the cookie to Secure, and false overrides it" do
    ENV["RACK_ENV"] = "production"
    get "/login", {}, "REMOTE_ADDR" => OUTSIDE_IP, "HTTPS" => "on"
    assert_match(/;\s*secure/i, last_response.headers["set-cookie"].to_s)

    # rack-test builds its session once with the first app, so boot a new
    # session for the app that reads the changed ENV.
    ENV["GEMINABOX_SECURE_COOKIE"] = "false"
    plain_http = Rack::Test::Session.new(boot)
    plain_http.get "/login", {}, "REMOTE_ADDR" => OUTSIDE_IP
    cookie = plain_http.last_response.headers["set-cookie"].to_s
    assert_match(/geminabox\.session=/, cookie)
    refute_match(/;\s*secure/i, cookie)
  end

  # Boots a fresh app, because config.ru reads the ENV at boot. Returns the
  # Set-Cookie header of GET /login and the text the boot wrote to stderr.
  def login_cookie_with(secure_cookie, rack_env: nil, https: true)
    ENV["GEMINABOX_SECURE_COOKIE"] = secure_cookie
    ENV["RACK_ENV"] = rack_env if rack_env
    cookie = nil
    _out, err = capture_io do
      session = Rack::Test::Session.new(boot)
      env = { "REMOTE_ADDR" => OUTSIDE_IP }
      env["HTTPS"] = "on" if https
      session.get "/login", {}, env
      cookie = session.last_response.headers["set-cookie"].to_s
    end
    [cookie, err]
  end

  test "GEMINABOX_SECURE_COOKIE accepts 1 and a padded, mixed-case true" do
    ["1", " TRUE "].each do |value|
      cookie, err = login_cookie_with(value)
      assert_match(/geminabox\.session=[^\n]*;\s*secure/i, cookie, "value #{value.inspect}")
      refute_match(/GEMINABOX_SECURE_COOKIE/, err, "value #{value.inspect} must not warn")
    end
  end

  test "GEMINABOX_SECURE_COOKIE=0 overrides the production default" do
    cookie, err = login_cookie_with("0", rack_env: "production", https: false)
    assert_match(/geminabox\.session=/, cookie)
    refute_match(/;\s*secure/i, cookie)
    refute_match(/GEMINABOX_SECURE_COOKIE/, err)
  end

  test "an unknown GEMINABOX_SECURE_COOKIE warns and keeps the production default" do
    cookie, err = login_cookie_with("no", rack_env: "production")
    assert_match(/geminabox\.session=[^\n]*;\s*secure/i, cookie)
    assert_includes err,
                    '[geminabox] GEMINABOX_SECURE_COOKIE="no" not recognized; use true or false. Using true.'
  end

  test "an unknown GEMINABOX_SECURE_COOKIE outside production warns and keeps Secure off" do
    cookie, err = login_cookie_with("no", https: false)
    assert_match(/geminabox\.session=/, cookie)
    refute_match(/;\s*secure/i, cookie)
    assert_includes err,
                    '[geminabox] GEMINABOX_SECURE_COOKIE="no" not recognized; use true or false. Using false.'
  end
end
