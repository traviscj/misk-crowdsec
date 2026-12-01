package tcj.crowdsec

import com.google.inject.Module
import javax.inject.Inject
import javax.inject.Singleton
import misk.Action
import misk.MiskTestingServiceModule
import misk.inject.KAbstractModule
import misk.testing.MiskTest
import misk.testing.MiskTestModule
import misk.web.Get
import misk.web.NetworkChain
import misk.web.NetworkInterceptor
import misk.web.ResponseContentType
import misk.web.WebActionModule
import misk.web.WebServerTestingModule
import misk.web.actions.WebAction
import misk.web.jetty.JettyService
import misk.web.mediatype.MediaTypes
import okhttp3.OkHttpClient
import okhttp3.Request
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test

class HelloAction @Inject constructor() : WebAction {
  @Get("/hello") @ResponseContentType(MediaTypes.TEXT_PLAIN_UTF8)
  fun get(): String = "hello"
}

class ProbeAction @Inject constructor() : WebAction {
  @Get("/wp-login.php") @ResponseContentType(MediaTypes.TEXT_PLAIN_UTF8)
  fun get(): String = "never"
}

/** What a service does with the library: a strike for every request to a path only a scanner asks for. */
@Singleton
class ProbeStrikes @Inject constructor(private val crowdsec: Crowdsec, private val address: ClientAddress) : NetworkInterceptor.Factory {
  override fun create(action: Action) = object : NetworkInterceptor {
    override fun intercept(chain: NetworkChain) {
      if (chain.httpCall.url.encodedPath.startsWith("/wp-")) {
        crowdsec.strike(address.of(chain.httpCall), "wordpress-probe")
        chain.httpCall.statusCode = 404
        chain.httpCall.takeResponseBody()?.use { it.writeUtf8("no") }
        return
      }
      chain.proceed(chain.httpCall)
    }
  }
}

/** [CrowdsecModule] in a real misk server, with the test client standing in as the trusted proxy. */
@MiskTest(startService = true)
class CrowdsecModuleTest {
  companion object {
    val lapi = FakeLapi().also { it.ban("192.0.2.7") }
  }

  @MiskTestModule val module: Module = object : KAbstractModule() {
    override fun configure() {
      install(MiskTestingServiceModule())
      install(WebServerTestingModule())
      install(CrowdsecModule(CrowdsecConfig(lapi_url = lapi.url, bouncer_key = lapi.bouncerKey, machine_id = lapi.machineId, machine_password = lapi.machinePassword, strikes = 3)))
      multibind<NetworkInterceptor.Factory>().to<ProbeStrikes>()
      install(WebActionModule.create<HelloAction>())
      install(WebActionModule.create<ProbeAction>())
    }
  }

  @Inject lateinit var jetty: JettyService
  @Inject lateinit var crowdsec: Crowdsec
  private val http = OkHttpClient()

  private fun get(path: String, forwardedFor: String?): Pair<Int, String> {
    val req = Request.Builder().url(jetty.httpServerUrl.resolve(path)!!)
    forwardedFor?.let { req.header("X-Forwarded-For", it) }
    return http.newCall(req.build()).execute().use { it.code to it.body.string() }
  }

  @Test
  fun `listed addresses are refused, the rest served, and probes get reported`() {
    assertThat(get("/hello", null)).isEqualTo(200 to "hello")
    assertThat(get("/hello", "192.0.2.8")).isEqualTo(200 to "hello")
    assertThat(get("/hello", "192.0.2.7")).describedAs("listed at startup").isEqualTo(403 to "forbidden")
    assertThat(crowdsec.refused.get()).isEqualTo(1)

    repeat(3) { assertThat(get("/wp-login.php", "192.0.2.66").first).isEqualTo(404) }
    assertThat(get("/hello", "192.0.2.66")).describedAs("refused at once after the third probe").isEqualTo(403 to "forbidden")
    val deadline = System.currentTimeMillis() + 5_000
    while (lapi.alerts.isEmpty() && System.currentTimeMillis() < deadline) Thread.sleep(20)
    assertThat(lapi.alerts.map { it["scenario"] }).containsExactly("misk/wordpress-probe")

    // The proxy itself (the bare test client) probing is not something to ban ourselves over.
    repeat(5) { get("/wp-login.php", null) }
    assertThat(get("/hello", null)).isEqualTo(200 to "hello")
  }
}
