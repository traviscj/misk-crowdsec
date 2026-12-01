package tcj.crowdsec

import java.time.Clock
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable

/**
 * The same calls against a real LAPI, because [FakeLapi] is only what we believe the protocol is.
 * Needs a throwaway bouncer key and machine; bans one documentation address (TEST-NET-1), which
 * the caller deletes afterwards (`cscli decisions delete --ip 192.0.2.77`).
 *
 *   CROWDSEC_LIVE_URL=http://127.0.0.1:18080 CROWDSEC_LIVE_BOUNCER_KEY=… \
 *   CROWDSEC_LIVE_MACHINE=… CROWDSEC_LIVE_PASSWORD=… ./gradlew test --tests '*LiveLapiTest'
 */
@EnabledIfEnvironmentVariable(named = "CROWDSEC_LIVE_URL", matches = ".+")
class LiveLapiTest {
  @Test
  fun `stream, report, and see our own ban come back`() {
    val config = CrowdsecConfig(
      lapi_url = System.getenv("CROWDSEC_LIVE_URL"), bouncer_key = System.getenv("CROWDSEC_LIVE_BOUNCER_KEY"),
      machine_id = System.getenv("CROWDSEC_LIVE_MACHINE"), machine_password = System.getenv("CROWDSEC_LIVE_PASSWORD"),
      strikes = 2, ban_duration = "2m", scenario_prefix = "misk-live-test",
    )
    val lapi = Lapi(config)
    val (startup, _) = lapi.stream(startup = true)
    println("live: ${startup.size} decisions at startup; types ${startup.groupingBy { it.type }.eachCount()}; scopes ${startup.groupingBy { it.scope }.eachCount()}")
    assertThat(startup.none { it.value == "192.0.2.77" }).isTrue()

    val crowdsec = Crowdsec(config, lapi, Clock.systemUTC())
    crowdsec.sync()
    println("live: ${crowdsec.size} listed after first sync")
    crowdsec.strike("192.0.2.77", "probe")
    assertThat(crowdsec.strike("192.0.2.77", "probe")).isTrue()
    assertThat(crowdsec.reported.get()).describedAs("the LAPI accepted the alert").isEqualTo(1)

    // A second bouncer-eye view, without the local shortcut: the ban must arrive through the stream.
    val (delta, _) = lapi.stream(startup = false)
    println("live: delta after report: $delta")
    assertThat(delta.map { it.value to it.type }).contains("192.0.2.77" to "ban")
    assertThat(delta.first { it.value == "192.0.2.77" }.scenario).isEqualTo("misk-live-test/probe")
  }
}
