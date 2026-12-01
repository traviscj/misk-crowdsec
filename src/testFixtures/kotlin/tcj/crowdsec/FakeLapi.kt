package tcj.crowdsec

import com.squareup.moshi.Moshi
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList

/**
 * An in-process CrowdSec local API: the decision stream for one bouncer key and alert intake for
 * one machine. Tests add and withdraw decisions with [ban] / [unban] and read what was reported
 * from [alerts]. Like the real one, a ban that arrives in an alert becomes a decision.
 */
class FakeLapi(val bouncerKey: String = "test-bouncer-key", val machineId: String = "test-machine", val machinePassword: String = "test-password") : AutoCloseable {
  private val json = Moshi.Builder().build().adapter<Any>(Any::class.java)
  private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
  private val active = LinkedHashMap<Long, Map<String, Any>>()
  private val pendingNew = ArrayList<Map<String, Any>>()
  private val pendingDeleted = ArrayList<Map<String, Any>>()
  private var nextId = 1L
  private var token = 0

  val url: String get() = "http://127.0.0.1:${server.address.port}"
  val alerts = CopyOnWriteArrayList<Map<*, *>>()
  /** Set to make every call fail, as when the LAPI is down or restarting. */
  @Volatile var broken = false
  @Volatile var streamCalls = 0

  init {
    server.createContext("/v1/decisions/stream") { ex -> handle(ex) { stream(ex) } }
    server.createContext("/v1/watchers/login") { ex -> handle(ex) { login(ex) } }
    server.createContext("/v1/alerts") { ex -> handle(ex) { alert(ex) } }
    server.start()
  }

  @Synchronized fun ban(value: String, scope: String = "Ip", type: String = "ban", scenario: String = "test/ban"): Long {
    val d = mapOf("id" to nextId++, "scope" to scope, "value" to value, "type" to type, "scenario" to scenario, "origin" to "crowdsec", "duration" to "4h")
    active[d["id"] as Long] = d
    pendingNew.add(d)
    return d["id"] as Long
  }

  @Synchronized fun unban(id: Long) {
    active.remove(id)?.let { pendingDeleted.add(it) }
  }

  @Synchronized private fun stream(ex: HttpExchange): Pair<Int, Any?> {
    streamCalls++
    if (ex.requestHeaders.getFirst("X-Api-Key") != bouncerKey) return 403 to mapOf("message" to "access forbidden")
    val startup = ex.requestURI.query.orEmpty().contains("startup=true")
    val out = mapOf("new" to (if (startup) active.values.toList() else pendingNew.toList()).ifEmpty { null }, "deleted" to pendingDeleted.toList().ifEmpty { null })
    pendingNew.clear(); pendingDeleted.clear()
    return 200 to out
  }

  @Synchronized private fun login(ex: HttpExchange): Pair<Int, Any?> {
    val body = json.fromJson(String(ex.requestBody.readAllBytes())) as Map<*, *>
    if (body["machine_id"] != machineId || body["password"] != machinePassword) return 403 to mapOf("message" to "incorrect Username or Password")
    return 200 to mapOf("code" to 200, "expire" to "2099-01-01T00:00:00Z", "token" to "jwt-${++token}")
  }

  @Synchronized private fun alert(ex: HttpExchange): Pair<Int, Any?> {
    if (ex.requestHeaders.getFirst("Authorization") != "Bearer jwt-$token" || token == 0) return 401 to mapOf("message" to "cookie token is empty")
    val posted = json.fromJson(String(ex.requestBody.readAllBytes())) as List<*>
    for (a in posted) {
      a as Map<*, *>
      alerts.add(a)
      for (d in a["decisions"] as List<*>) { d as Map<*, *>; ban(d["value"] as String, d["scope"] as String, d["type"] as String, d["scenario"] as String) }
    }
    return 201 to posted.indices.map { "${it + 1}" }
  }

  /** Forget issued tokens, as a LAPI restart does: the next alert gets a 401 and the client must log in again. */
  @Synchronized fun expireTokens() { token += 100 }

  private fun handle(ex: HttpExchange, work: () -> Pair<Int, Any?>) {
    val (code, body) = if (broken) 500 to mapOf("message" to "broken") else work()
    val bytes = json.toJson(body).toByteArray()
    ex.responseHeaders.add("Content-Type", "application/json")
    ex.sendResponseHeaders(code, bytes.size.toLong())
    ex.responseBody.use { it.write(bytes) }
  }

  override fun close() = server.stop(0)
}
