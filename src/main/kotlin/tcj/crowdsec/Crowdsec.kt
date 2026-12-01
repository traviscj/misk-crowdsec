package tcj.crowdsec

import com.google.common.util.concurrent.AbstractIdleService
import com.google.inject.Provides
import com.squareup.moshi.Moshi
import com.squareup.moshi.Types
import jakarta.servlet.http.HttpServletRequest
import java.net.InetAddress
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.inject.Inject
import javax.inject.Singleton
import misk.Action
import misk.ServiceModule
import misk.inject.KAbstractModule
import misk.scope.ActionScoped
import misk.web.HttpCall
import misk.web.NetworkChain
import misk.web.NetworkInterceptor
import org.slf4j.LoggerFactory

/**
 * How a misk service talks to a CrowdSec local API (LAPI). Two independent halves:
 *
 *  - **bouncer** ([bouncer_key]): the service keeps the LAPI's ban list in memory and refuses
 *    requests from addresses on it. For deployments with no firewall bouncer in front, or where the
 *    firewall only ever sees a proxy's address.
 *  - **watcher** ([machine_id] + [machine_password]): the service tells the LAPI about clients it
 *    has caught misbehaving ([Crowdsec.strike]); the resulting ban is enforced by every bouncer the
 *    LAPI serves, not just this process.
 *
 * With neither set the module is inert. The LAPI being down never fails a request: the last known
 * list stays in force and reports are dropped.
 */
data class CrowdsecConfig(
  val lapi_url: String = "http://127.0.0.1:8080",
  /** `cscli bouncers add <name>` prints it. */
  val bouncer_key: String? = null,
  /** `cscli machines add <name> --password <pw> -f /dev/null`. */
  val machine_id: String? = null,
  val machine_password: String? = null,
  /** How often to ask the LAPI what changed, and how often to throw the list away and fetch it whole. */
  val poll_seconds: Long = 10,
  val resync_seconds: Long = 600,
  /** Decision types that mean "refuse". A `captcha` decision cannot be honoured here and is ignored unless listed. */
  val block_types: List<String> = listOf("ban"),
  val block_status: Int = 403,
  /** Peers whose [forwarded_header] is believed. Anything else is its own client, whatever it claims. */
  val trusted_proxies: List<String> = listOf("127.0.0.1/32", "::1/128"),
  val forwarded_header: String = "X-Forwarded-For",
  /** Never refused and never reported: your own networks. CrowdSec's parser whitelists do NOT cover reports made here. */
  val exempt: List<String> = listOf(),
  /** [strikes] within [strike_window_seconds] from one address is a report, with a ban of [ban_duration]. */
  val strikes: Int = 8,
  val strike_window_seconds: Long = 60,
  val ban_duration: String = "4h",
  /** Reports show up in `cscli alerts list` as `<scenario_prefix>/<kind>`. */
  val scenario_prefix: String = "misk",
) {
  val bouncing get() = !bouncer_key.isNullOrBlank()
  val watching get() = !machine_id.isNullOrBlank() && !machine_password.isNullOrBlank()
}

/** Addresses and CIDR ranges, v4 and v6. Text that is not an address literal is never looked up, only rejected. */
class IpSet(entries: Collection<String> = emptyList()) {
  private val exact = HashSet<String>()
  private val ranges = ArrayList<Pair<ByteArray, Int>>()

  init { entries.forEach { add(it) } }

  val size get() = exact.size + ranges.size

  fun add(entry: String): Boolean {
    val addr = parse(entry.substringBefore('/')) ?: return false
    val bits = addr.address.size * 8
    val prefix = if ('/' in entry) entry.substringAfter('/').toIntOrNull()?.takeIf { it in 0..bits } ?: return false else bits
    if (prefix == bits) exact.add(addr.hostAddress) else ranges.add(addr.address to prefix)
    return true
  }

  operator fun contains(ip: String): Boolean {
    val addr = parse(ip) ?: return false
    if (addr.hostAddress in exact) return true
    val raw = addr.address
    return ranges.any { (net, prefix) -> net.size == raw.size && sameNetwork(net, raw, prefix) }
  }

  companion object {
    private val LITERAL = Regex("[0-9a-fA-F:.]{2,45}")

    /** Canonical form of an address literal (so `::ffff:1.2.3.4`, `1.2.3.4` and odd v6 spellings compare equal), or null. */
    fun parse(text: String): InetAddress? {
      val t = text.trim().removePrefix("[").removeSuffix("]")
      if (!LITERAL.matches(t) || (':' !in t && t.count { it == '.' } != 3)) return null
      return try { InetAddress.getByName(t) } catch (e: Exception) { null }
    }

    fun canonical(text: String): String? = parse(text)?.hostAddress

    private fun sameNetwork(a: ByteArray, b: ByteArray, prefix: Int): Boolean {
      val whole = prefix / 8
      for (i in 0 until whole) if (a[i] != b[i]) return false
      val rest = prefix % 8
      if (rest == 0) return true
      val mask = (0xFF shl (8 - rest)) and 0xFF
      return (a[whole].toInt() and mask) == (b[whole].toInt() and mask)
    }
  }
}

/** One entry of the LAPI's decision stream. */
data class Decision(val id: Long, val scope: String, val value: String, val type: String, val scenario: String = "")

class LapiException(message: String) : RuntimeException(message)

/** The three LAPI calls this needs. JDK HTTP client, short timeouts: it sits beside the request path. */
open class Lapi(private val config: CrowdsecConfig) {
  private val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build()
  private val json = Moshi.Builder().build().adapter<Any>(Any::class.java)
  private val base = config.lapi_url.trimEnd('/')
  @Volatile private var token: String? = null

  /** What changed since this bouncer last asked; with [startup], everything in force. */
  open fun stream(startup: Boolean): Pair<List<Decision>, List<Decision>> {
    val req = HttpRequest.newBuilder(URI.create("$base/v1/decisions/stream?startup=$startup"))
      .timeout(Duration.ofSeconds(10)).header("X-Api-Key", config.bouncer_key ?: "").header("User-Agent", AGENT).GET().build()
    val res = http.send(req, HttpResponse.BodyHandlers.ofString())
    if (res.statusCode() != 200) throw LapiException("decisions/stream -> ${res.statusCode()}")
    val body = json.fromJson(res.body()) as? Map<*, *> ?: return emptyList<Decision>() to emptyList()
    return decisions(body["new"]) to decisions(body["deleted"])
  }

  /** Files an alert that carries its own ban, the way `cscli decisions add` does. */
  open fun ban(ip: String, scenario: String, message: String, duration: String, events: Int, start: Instant, stop: Instant) {
    val alert = mapOf(
      "scenario" to scenario, "scenario_hash" to "", "scenario_version" to "", "message" to message,
      "events_count" to events, "events" to emptyList<Any>(), "capacity" to 0, "leakspeed" to "0", "simulated" to false,
      "start_at" to start.toString(), "stop_at" to stop.toString(),
      "source" to mapOf("scope" to "Ip", "value" to ip, "ip" to ip),
      "decisions" to listOf(mapOf("type" to "ban", "scope" to "Ip", "value" to ip, "duration" to duration, "origin" to "cscli", "scenario" to scenario)),
    )
    val body = json.toJson(listOf(alert))
    var res = post("/v1/alerts", body, token ?: login())
    if (res.statusCode() == 401) res = post("/v1/alerts", body, login())
    if (res.statusCode() !in 200..299) throw LapiException("alerts -> ${res.statusCode()} ${res.body().take(200)}")
  }

  private fun login(): String {
    val body = json.toJson(mapOf("machine_id" to config.machine_id, "password" to config.machine_password, "scenarios" to emptyList<String>()))
    val res = post("/v1/watchers/login", body, null)
    if (res.statusCode() != 200) throw LapiException("watchers/login -> ${res.statusCode()}")
    val t = (json.fromJson(res.body()) as? Map<*, *>)?.get("token") as? String ?: throw LapiException("watchers/login: no token")
    token = t
    return t
  }

  private fun post(path: String, body: String, bearer: String?): HttpResponse<String> {
    val req = HttpRequest.newBuilder(URI.create(base + path)).timeout(Duration.ofSeconds(10))
      .header("Content-Type", "application/json").header("User-Agent", AGENT)
    bearer?.let { req.header("Authorization", "Bearer $it") }
    return http.send(req.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString())
  }

  private fun decisions(raw: Any?): List<Decision> = (raw as? List<*>).orEmpty().mapNotNull { d ->
    val m = d as? Map<*, *> ?: return@mapNotNull null
    Decision(
      id = (m["id"] as? Number)?.toLong() ?: return@mapNotNull null,
      scope = m["scope"] as? String ?: return@mapNotNull null,
      value = m["value"] as? String ?: return@mapNotNull null,
      type = m["type"] as? String ?: return@mapNotNull null,
      scenario = m["scenario"] as? String ?: "",
    )
  }

  private companion object {
    const val AGENT = "misk-crowdsec/0.1"
  }
}

/**
 * The ban list and the strike counter. Thread-safe; nothing here blocks a request on the network
 * ([sync] runs on the service's own thread, reports go out on it too).
 */
@Singleton
class Crowdsec @Inject constructor(val config: CrowdsecConfig, private val lapi: Lapi, private val clock: Clock) {
  private val log = LoggerFactory.getLogger(Crowdsec::class.java)
  private val trusted = IpSet(config.trusted_proxies)
  private val exempt = IpSet(config.exempt)
  private val blockTypes = config.block_types.map { it.lowercase() }.toSet()

  /** Decision ids per value: an address stays refused until its last decision is withdrawn. */
  private class Bans(val ids: Map<String, Set<Long>>) {
    val set = IpSet(ids.keys)
  }
  @Volatile private var bans = Bans(emptyMap())
  /** Addresses this process reported, refused here at once instead of a poll later. */
  private val own = ConcurrentHashMap<String, Instant>()
  private val recent = ConcurrentHashMap<String, ArrayDeque<Instant>>()
  @Volatile private var lastFull: Instant = Instant.EPOCH
  @Volatile var lastSync: Instant? = null; private set
  @Volatile internal var reporter: ((() -> Unit) -> Unit) = { it() }

  val refused = AtomicLong()
  val reported = AtomicLong()
  val size get() = bans.set.size

  /**
   * Who is really asking: the socket peer, unless the peer is one of our proxies, in which case the
   * right-most forwarded address that is not. (Left-most is whatever the client typed.)
   */
  fun clientIp(peer: String, forwarded: String?): String {
    val self = IpSet.canonical(peer) ?: return peer
    if (forwarded.isNullOrBlank() || self !in trusted) return self
    for (hop in forwarded.split(',').asReversed()) {
      val ip = IpSet.canonical(hop) ?: return self
      if (ip !in trusted) return ip
    }
    return self
  }

  fun blocked(ip: String): Boolean {
    if (ip in exempt) return false
    val until = own[ip]
    if (until != null) { if (until.isAfter(clock.instant())) return true else own.remove(ip, until) }
    return config.bouncing && ip in bans.set
  }

  /**
   * Counts something only an attacker does (a probe for a path this service has never had, a forged
   * token): never an honest client's mistake, because [CrowdsecConfig.strikes] of them is a ban on
   * every port the LAPI's bouncers guard. Returns true when this strike crossed the line.
   */
  fun strike(ip: String, kind: String): Boolean {
    val addr = IpSet.canonical(ip) ?: return false
    if (!config.watching || addr in exempt || addr in trusted || own.containsKey(addr)) return false
    val now = clock.instant()
    val window = Duration.ofSeconds(config.strike_window_seconds)
    if (recent.size > MAX_TRACKED) recent.clear()
    val hits = recent.computeIfAbsent(addr) { ArrayDeque() }
    val first: Instant
    val count: Int
    synchronized(hits) {
      hits.addLast(now)
      while (hits.first().isBefore(now.minus(window))) hits.removeFirst()
      if (hits.size < config.strikes) return false
      first = hits.first(); count = hits.size
    }
    recent.remove(addr)
    own[addr] = now.plus(parseDuration(config.ban_duration))
    val scenario = "${config.scenario_prefix}/$kind"
    reporter {
      try {
        lapi.ban(addr, scenario, "$count × $kind in ${Duration.between(first, now).seconds}s", config.ban_duration, count, first, now)
        reported.incrementAndGet()
        log.info("crowdsec: reported {} for {}", addr, scenario)
      } catch (e: Exception) {
        log.warn("crowdsec: could not report {} ({}); refusing it here only", addr, e.message)
      }
    }
    return true
  }

  /** One poll. Throws when the LAPI cannot be reached; what was known stays in force. */
  fun sync() {
    if (!config.bouncing) return
    val now = clock.instant()
    val full = Duration.between(lastFull, now).seconds >= config.resync_seconds
    val (added, removed) = lapi.stream(startup = full)
    val ids = if (full) HashMap() else HashMap(bans.ids)
    for (d in removed) key(d)?.let { k -> ids[k]?.minus(d.id).let { left -> if (left.isNullOrEmpty()) ids.remove(k) else ids[k] = left } }
    for (d in added) if (d.type.lowercase() in blockTypes) key(d)?.let { k -> ids[k] = ids[k].orEmpty() + d.id }
    if (full || added.isNotEmpty() || removed.isNotEmpty()) bans = Bans(ids)
    if (full) lastFull = now
    lastSync = now
    own.entries.removeIf { !it.value.isAfter(now) }
  }

  private fun key(d: Decision): String? = when (d.scope.lowercase()) {
    "ip" -> IpSet.canonical(d.value)
    "range" -> d.value.takeIf { IpSet().add(it) }
    else -> null
  }

  companion object {
    private const val MAX_TRACKED = 50_000

    /** CrowdSec durations are Go's: `4h`, `30m`, `1h30m`, `90s`. */
    fun parseDuration(text: String): Duration {
      var total = Duration.ZERO
      for (m in Regex("(\\d+)(h|m|s)").findAll(text)) {
        val n = m.groupValues[1].toLong()
        total = total.plus(when (m.groupValues[2]) { "h" -> Duration.ofHours(n); "m" -> Duration.ofMinutes(n); else -> Duration.ofSeconds(n) })
      }
      return if (total.isZero) Duration.ofHours(4) else total
    }
  }
}

/** The address behind the current request, for calling [Crowdsec.strike] from an interceptor or action. */
@Singleton
class ClientAddress @Inject constructor(
  private val crowdsec: Crowdsec,
  private val request: @JvmSuppressWildcards ActionScoped<HttpServletRequest>,
) {
  fun of(call: HttpCall): String = crowdsec.clientIp(request.get().remoteAddr, call.requestHeaders[crowdsec.config.forwarded_header])
}

/** Refuses listed addresses before anything else in the service sees the request. */
@Singleton
class CrowdsecInterceptor @Inject constructor(private val crowdsec: Crowdsec, private val address: ClientAddress) : NetworkInterceptor.Factory {
  private val interceptor = object : NetworkInterceptor {
    override fun intercept(chain: NetworkChain) {
      val call = chain.httpCall
      if (crowdsec.blocked(address.of(call))) {
        crowdsec.refused.incrementAndGet()
        call.statusCode = crowdsec.config.block_status
        call.setResponseHeader("Content-Type", "text/plain;charset=utf-8")
        call.takeResponseBody()?.use { it.writeUtf8("forbidden") }
        return
      }
      chain.proceed(call)
    }
  }

  override fun create(action: Action): NetworkInterceptor = interceptor
}

/** Keeps the list fresh and carries reports to the LAPI, on one daemon thread. */
@Singleton
class CrowdsecService @Inject constructor(private val crowdsec: Crowdsec) : AbstractIdleService() {
  private val log = LoggerFactory.getLogger(CrowdsecService::class.java)
  private var executor: ScheduledExecutorService? = null
  private var failing = false

  override fun startUp() {
    val config = crowdsec.config
    if (!config.bouncing && !config.watching) return
    val ex = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "crowdsec").apply { isDaemon = true } }
    executor = ex
    crowdsec.reporter = { work -> ex.execute(work) }
    if (config.bouncing) {
      poll()
      ex.scheduleWithFixedDelay(::poll, config.poll_seconds, config.poll_seconds, TimeUnit.SECONDS)
    }
    log.info("crowdsec: bouncer {}, watcher {}, {} address(es) listed", if (config.bouncing) "on" else "off", if (config.watching) "on" else "off", crowdsec.size)
  }

  private fun poll() {
    try {
      crowdsec.sync()
      if (failing) log.info("crowdsec: local API is back, {} listed", crowdsec.size)
      failing = false
    } catch (e: Exception) {
      // Once per outage, not once per poll.
      if (!failing) log.warn("crowdsec: local API unreachable ({}); keeping the {} address(es) already listed", e.message ?: e.javaClass.simpleName, crowdsec.size)
      failing = true
    }
  }

  override fun shutDown() {
    executor?.shutdownNow()
  }
}

/**
 * Everything, for `install(CrowdsecModule(config.crowdsec))`. Install it before the service's own
 * interceptors so a refused address costs nothing further.
 */
class CrowdsecModule(private val config: CrowdsecConfig) : KAbstractModule() {
  override fun configure() {
    bind<CrowdsecConfig>().toInstance(config)
    multibind<NetworkInterceptor.Factory>().to<CrowdsecInterceptor>()
    install(ServiceModule<CrowdsecService>())
  }

  @Provides @Singleton
  fun lapi(config: CrowdsecConfig): Lapi = Lapi(config)
}
