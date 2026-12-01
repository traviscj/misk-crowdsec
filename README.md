# misk-crowdsec

[![ci](https://github.com/traviscj/misk-crowdsec/actions/workflows/ci.yml/badge.svg)](https://github.com/traviscj/misk-crowdsec/actions/workflows/ci.yml)

[CrowdSec](https://www.crowdsec.net/) for a [misk](https://github.com/cashapp/misk) service, in one
module. Two halves, each on only when it has credentials:

| half | needs | does |
|---|---|---|
| **bouncer** | `bouncer_key` | keeps the local API's ban list in memory (stream poll, whole refetch every 10 min) and answers listed addresses `403` before anything else runs |
| **watcher** | `machine_id` + `machine_password` | `crowdsec.strike(ip, kind)`: enough strikes in a window files an alert carrying a ban, which every bouncer of that CrowdSec enforces (firewall included), and refuses the address here at once |

If a firewall bouncer already runs on the host, the bouncer half adds nothing there; the watcher
half is the useful one, for things only the application can tell are hostile. Without a firewall
bouncer, or behind a proxy that hides clients from the firewall, use both.

```kotlin
install(CrowdsecModule(config.crowdsec))   // before your own interceptors
```

```yaml
crowdsec:
  lapi_url: http://127.0.0.1:8080
  bouncer_key: …            # cscli bouncers add my-service
  machine_id: my-service    # cscli machines add my-service --password … -f /dev/null
  machine_password: …
  trusted_proxies: [127.0.0.1/32, "::1/128"]   # whose X-Forwarded-For is believed
  exempt: [203.0.113.0/24]                     # never refused, never reported
  strikes: 8                # in strike_window_seconds (60) -> ban_duration (4h)
```

Reporting, from an interceptor or action:

```kotlin
class Gate @Inject constructor(private val crowdsec: Crowdsec, private val address: ClientAddress) … {
  // a signed-out request for a path this service has never had
  crowdsec.strike(address.of(chain.httpCall), "unknown-path")   // shows up as misk/unknown-path
}
```

## Using it

    implementation("tcj:misk-crowdsec:0.1.0")
    testImplementation(testFixtures("tcj:misk-crowdsec:0.1.0"))   // FakeLapi: an in-process CrowdSec local API

It is not on Maven Central. Consumers pull it straight from this repository as a Gradle source
dependency, in their `settings.gradle.kts` (version `0.1.0` resolves to the git tag `0.1.0`):

    sourceControl {
      gitRepository(uri("https://github.com/traviscj/misk-crowdsec.git")) { producesModule("tcj:misk-crowdsec") }
    }

or, to work on both at once, from a sibling checkout as a composite build:

    file("../misk-crowdsec").takeIf { it.isDirectory }?.let { includeBuild(it) }

## Things to know

- **Strike only what an honest client never does.** A ban made here is a ban on every port the
  CrowdSec's bouncers guard, ssh included. A `401` is not a strike (an app with an expired token
  retries); a probe for `/wp-login.php` is. CrowdSec's parser whitelists do not apply to alerts
  filed over the API, so list your own networks in `exempt`.
- **Client address**: the socket peer, unless the peer is in `trusted_proxies`; then the right-most
  address in `X-Forwarded-For` that is not a trusted proxy. A stranger's header is ignored.
- **The local API being down fails nothing**: the last list stays in force, reports are dropped
  (the address is still refused by this process), one warning per outage.
- Only `ban` decisions on `Ip` and `Range` scopes are honoured (`block_types` to change the first).
- State is in memory: the list is refetched at startup, strike counts do not survive a restart and
  are per process.

## Tests

`./gradlew test` (JDK from hermit: `. bin/activate-hermit`). `FakeLapi` is published as a test
fixture for consumers. `LiveLapiTest` runs the same calls against a real local API when
`CROWDSEC_LIVE_*` are set (see the file); verified against CrowdSec v1.7.7.

## License

MIT.
