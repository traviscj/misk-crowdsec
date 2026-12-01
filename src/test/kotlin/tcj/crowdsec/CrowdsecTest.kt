package tcj.crowdsec

import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test

class TickingClock(var now: Instant = Instant.parse("2026-12-01T12:00:00Z")) : Clock() {
  override fun instant() = now
  override fun getZone() = ZoneOffset.UTC
  override fun withZone(zone: java.time.ZoneId?) = this
  fun advance(seconds: Long) { now = now.plusSeconds(seconds) }
}

class CrowdsecTest {
  private val lapi = FakeLapi()
  private val clock = TickingClock()

  @AfterEach fun tearDown() = lapi.close()

  private fun crowdsec(edit: (CrowdsecConfig) -> CrowdsecConfig = { it }): Crowdsec {
    val config = edit(CrowdsecConfig(lapi_url = lapi.url, bouncer_key = lapi.bouncerKey, machine_id = lapi.machineId, machine_password = lapi.machinePassword, strikes = 3))
    return Crowdsec(config, Lapi(config), clock)
  }

  @Test
  fun `ip set matches addresses and ranges and never resolves names`() {
    val set = IpSet(listOf("192.0.2.7", "198.51.100.0/24", "2001:db8::/32", "203.0.113.128/25"))
    assertThat("192.0.2.7" in set).isTrue()
    assertThat("192.0.2.8" in set).isFalse()
    assertThat("198.51.100.255" in set).isTrue()
    assertThat("198.51.101.0" in set).isFalse()
    assertThat("203.0.113.129" in set).isTrue()
    assertThat("203.0.113.127" in set).isFalse()
    assertThat("2001:db8:0:0::1" in set).isTrue()
    assertThat("2001:db9::1" in set).isFalse()
    assertThat("::ffff:192.0.2.7" in set).describedAs("v4-mapped v6 is the v4 address").isTrue()
    assertThat("localhost" in set).isFalse()
    assertThat(IpSet().add("example.com")).isFalse()
    assertThat(IpSet().add("10.0.0.0/33")).isFalse()
    assertThat(IpSet.canonical("2001:DB8:0:0:0:0:0:1")).isEqualTo(IpSet.canonical("2001:db8::1"))
  }

  @Test
  fun `the client is the right-most forwarded address our proxies did not add`() {
    val c = crowdsec { it.copy(trusted_proxies = listOf("127.0.0.1/32", "10.0.0.0/8")) }
    assertThat(c.clientIp("127.0.0.1", "192.0.2.9")).isEqualTo("192.0.2.9")
    assertThat(c.clientIp("127.0.0.1", "1.1.1.1, 192.0.2.9, 10.0.0.5")).describedAs("left-most is the client's own claim").isEqualTo("192.0.2.9")
    assertThat(c.clientIp("192.0.2.50", "1.1.1.1")).describedAs("a stranger's header is not believed").isEqualTo("192.0.2.50")
    assertThat(c.clientIp("127.0.0.1", null)).isEqualTo("127.0.0.1")
    assertThat(c.clientIp("127.0.0.1", "not-an-address")).isEqualTo("127.0.0.1")
    assertThat(c.clientIp("127.0.0.1", "10.0.0.5")).describedAs("nothing but proxies").isEqualTo("127.0.0.1")
  }

  @Test
  fun `the list follows the stream`() {
    val c = crowdsec()
    val first = lapi.ban("192.0.2.7")
    lapi.ban("198.51.100.0/24", scope = "Range")
    lapi.ban("192.0.2.99", type = "captcha")
    c.sync()
    assertThat(c.blocked("192.0.2.7")).isTrue()
    assertThat(c.blocked("198.51.100.20")).isTrue()
    assertThat(c.blocked("192.0.2.99")).describedAs("a captcha decision is not a ban").isFalse()
    assertThat(c.blocked("192.0.2.8")).isFalse()

    // A second decision on the same address keeps it listed when the first is withdrawn.
    clock.advance(10)
    val second = lapi.ban("192.0.2.7", scenario = "test/other")
    c.sync()
    lapi.unban(first)
    c.sync()
    assertThat(c.blocked("192.0.2.7")).isTrue()
    lapi.unban(second)
    c.sync()
    assertThat(c.blocked("192.0.2.7")).isFalse()
    assertThat(c.blocked("198.51.100.20")).isTrue()
  }

  @Test
  fun `an unreachable api keeps what was known and a full resync repairs drift`() {
    val c = crowdsec { it.copy(resync_seconds = 600) }
    val id = lapi.ban("192.0.2.7")
    c.sync()
    lapi.broken = true
    assertThatThrownBy { c.sync() }.isInstanceOf(LapiException::class.java)
    assertThat(c.blocked("192.0.2.7")).isTrue()

    // The withdrawal is announced while we are not listening; only a whole fetch notices.
    lapi.broken = false
    lapi.unban(id)
    Lapi(c.config).stream(startup = false)
    clock.advance(30); c.sync()
    assertThat(c.blocked("192.0.2.7")).describedAs("drifted").isTrue()
    clock.advance(600); c.sync()
    assertThat(c.blocked("192.0.2.7")).isFalse()
  }

  @Test
  fun `a wrong bouncer key is an error, not an empty list`() {
    val c = crowdsec { it.copy(bouncer_key = "nope") }
    assertThatThrownBy { c.sync() }.hasMessageContaining("403")
  }

  @Test
  fun `enough strikes in the window is one report and an immediate local ban`() {
    val c = crowdsec()
    assertThat(c.strike("192.0.2.7", "unknown-path")).isFalse()
    clock.advance(50)
    assertThat(c.strike("192.0.2.7", "unknown-path")).isFalse()
    clock.advance(50)
    assertThat(c.strike("192.0.2.7", "unknown-path")).describedAs("the first has aged out").isFalse()
    assertThat(lapi.alerts).isEmpty()
    assertThat(c.blocked("192.0.2.7")).isFalse()

    clock.advance(5)
    assertThat(c.strike("192.0.2.7", "unknown-path")).isTrue()
    assertThat(c.blocked("192.0.2.7")).describedAs("before any poll").isTrue()
    assertThat(lapi.alerts).hasSize(1)
    val alert = lapi.alerts[0]
    assertThat(alert["scenario"]).isEqualTo("misk/unknown-path")
    assertThat((alert["source"] as Map<*, *>)["value"]).isEqualTo("192.0.2.7")
    @Suppress("UNCHECKED_CAST")
    val decision = (alert["decisions"] as List<*>)[0] as Map<String, Any?>
    assertThat(decision).containsEntry("type", "ban").containsEntry("scope", "Ip").containsEntry("value", "192.0.2.7").containsEntry("duration", "4h")

    // More of the same while banned is not more reports.
    repeat(10) { c.strike("192.0.2.7", "unknown-path") }
    assertThat(lapi.alerts).hasSize(1)
    assertThat(c.reported.get()).isEqualTo(1)

    // The local ban lasts as long as the one asked for, then the LAPI's word is all there is.
    clock.advance(Duration.ofHours(4).seconds + 1)
    assertThat(crowdsec { it.copy(bouncer_key = null) }.blocked("192.0.2.7")).isFalse()
  }

  @Test
  fun `exempt networks and our own proxies are never reported or refused`() {
    val c = crowdsec { it.copy(exempt = listOf("203.0.113.0/24")) }
    repeat(20) { c.strike("203.0.113.5", "unknown-path") }
    repeat(20) { c.strike("127.0.0.1", "unknown-path") }
    repeat(20) { c.strike("not-an-address", "unknown-path") }
    assertThat(lapi.alerts).isEmpty()
    lapi.ban("203.0.113.5")
    c.sync()
    assertThat(c.blocked("203.0.113.5")).isFalse()
  }

  @Test
  fun `a report survives the api forgetting our login, and a dead api only costs the report`() {
    val c = crowdsec()
    repeat(3) { c.strike("192.0.2.1", "probe") }
    lapi.expireTokens()
    repeat(3) { c.strike("192.0.2.2", "probe") }
    assertThat(lapi.alerts.map { (it["source"] as Map<*, *>)["value"] }).containsExactly("192.0.2.1", "192.0.2.2")

    lapi.broken = true
    repeat(3) { c.strike("192.0.2.3", "probe") }
    assertThat(lapi.alerts).hasSize(2)
    assertThat(c.blocked("192.0.2.3")).describedAs("still refused here").isTrue()
  }

  @Test
  fun `without credentials each half is off`() {
    val c = crowdsec { it.copy(bouncer_key = null, machine_id = null) }
    lapi.ban("192.0.2.7")
    c.sync()
    repeat(20) { c.strike("192.0.2.8", "probe") }
    assertThat(c.blocked("192.0.2.7")).isFalse()
    assertThat(c.blocked("192.0.2.8")).isFalse()
    assertThat(lapi.streamCalls).isZero()
    assertThat(lapi.alerts).isEmpty()
  }

  @Test
  fun `go durations`() {
    assertThat(Crowdsec.parseDuration("4h")).isEqualTo(Duration.ofHours(4))
    assertThat(Crowdsec.parseDuration("1h30m")).isEqualTo(Duration.ofMinutes(90))
    assertThat(Crowdsec.parseDuration("90s")).isEqualTo(Duration.ofSeconds(90))
  }
}
