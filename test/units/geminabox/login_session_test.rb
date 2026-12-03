# frozen_string_literal: true

require_relative '../../test_helper'
require 'minitest/mock'

class LoginSessionTest < Minitest::Test
  ENV_KEYS = %w[GEMINABOX_SESSION_IDLE_SECONDS GEMINABOX_SESSION_MAX_SECONDS].freeze
  T0 = 1_700_000_000

  def setup
    @env_backup = ENV.to_h.slice(*ENV_KEYS)
    ENV_KEYS.each { |key| ENV.delete(key) }
  end

  def teardown
    ENV_KEYS.each { |key| ENV.delete(key) }
    @env_backup.each { |key, value| ENV[key] = value }
  end

  def at(time, &block)
    Geminabox::LoginSession.stub(:now, time, &block)
  end

  def start_session(time = T0)
    session = {}
    at(time) { Geminabox::LoginSession.start(session, "admin") }
    session
  end

  def active_at?(session, time)
    at(time) { Geminabox::LoginSession.active?(session) }
  end

  def test_a_started_session_is_active_and_records_the_times
    session = start_session

    assert_equal true, session[:logged_in]
    assert_equal "admin", session[:username]
    assert_equal T0, session[:logged_in_at]
    assert_equal T0, session[:seen_at]
  end

  def test_active_refreshes_seen_at
    session = start_session

    assert active_at?(session, T0 + 500)
    assert_equal T0 + 500, session[:seen_at]
    assert_equal T0, session[:logged_in_at]
  end

  def test_a_session_idle_for_the_limit_expires_and_is_cleared
    session = start_session
    assert active_at?(start_session, T0 + 999)

    refute active_at?(session, T0 + 1000)
    assert_empty session
  end

  def test_activity_keeps_a_session_alive_until_the_max_age
    session = start_session
    time = T0
    while time + 900 < T0 + 43_200
      time += 900
      assert active_at?(session, time), "expired at +#{time - T0}"
    end

    refute active_at?(session, T0 + 43_200)
    assert_empty session
  end

  def test_a_session_without_timestamps_is_cleared
    session = { logged_in: true }

    refute active_at?(session, T0)
    assert_empty session
  end

  def test_the_flag_must_be_exactly_true
    session = { logged_in: "true", logged_in_at: T0, seen_at: T0 }

    refute active_at?(session, T0)
  end

  def test_a_session_with_non_integer_timestamps_is_cleared
    session = { logged_in: true, logged_in_at: "1", seen_at: T0 }

    refute active_at?(session, T0)
    assert_empty session
  end

  def test_a_nil_session_is_not_active
    refute active_at?(nil, T0)
  end

  def test_the_idle_limit_reads_its_env_var
    ENV["GEMINABOX_SESSION_IDLE_SECONDS"] = "60"
    assert_equal 60, Geminabox::LoginSession.idle_seconds

    ENV["GEMINABOX_SESSION_IDLE_SECONDS"] = "abc"
    assert_equal 1000, Geminabox::LoginSession.idle_seconds

    ENV["GEMINABOX_SESSION_IDLE_SECONDS"] = "-5"
    assert_equal 1000, Geminabox::LoginSession.idle_seconds
  end

  def test_the_idle_env_var_applies_to_a_session
    ENV["GEMINABOX_SESSION_IDLE_SECONDS"] = "60"
    session = start_session

    assert active_at?(session, T0 + 59)
    refute active_at?(session, T0 + 59 + 60)
  end

  def test_the_max_limit_reads_its_env_var
    ENV["GEMINABOX_SESSION_MAX_SECONDS"] = "120"
    assert_equal 120, Geminabox::LoginSession.max_seconds

    ENV["GEMINABOX_SESSION_MAX_SECONDS"] = "0"
    assert_equal 43_200, Geminabox::LoginSession.max_seconds
  end
end
