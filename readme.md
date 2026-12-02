# nrf-ble

A minimal Bluetooth LE host for Linux and BlueZ on the nRF52832, the nRF52833 and the nRF51, written in Rust on Embassy.
It serves one central as a peripheral, on the link layer of [nrf-ll](https://github.com/kufuchs1/nrf-ll), which drives
the radio directly and which this crate re-exports under its own module names (`nrf_ble::link`, `nrf_ble::radio`,
`nrf_ble::clock`, `nrf_ble::controller`, `nrf_ble::PPI_CHANNELS`, ...), so a firmware reaches the host and the link
layer through this crate alone. Three firmwares use it from its main branch: those of the Logitech MX Master 3S mouse
and the MX Keys S keyboard on the nRF52832, and that of a presentation remote on an nRF51802. The host runs on hardware
with BlueZ in the presentation remote on the nRF51 (see [nRF51](#nrf51)) and in the mouse on the nRF52832: extended and
directed advertising on LE 2M, pairing, reconnection and EATT with BlueZ 5.88 on Linux 7.3. The nRF52833 builds and
passes the host tests, but nothing has run on one yet, and neither has its optional LE Coded (long range, the feature
`coded-phy`). Where this readme says "the nRF52 chips", it means the nRF52832 and the nRF52833. What nrf-ll's link layer
does, its features, and how far each part of it has run on hardware, is in [its
readme](https://github.com/kufuchs1/nrf-ll#readme).

## Status

The host (`src/host`) talks to the link layer through nrf-ll's typed Rust API (`link`, see
[The link layer](#the-link-layer)), with no HCI between them: no command or event is encoded into bytes. Its only target
is Linux with BlueZ.

The crate is device-agnostic: it holds no device's attribute table, name, appearance, connection parameters or
advertising. Each firmware defines those itself with the crate's building blocks, as [A device](#a-device) shows.

What it holds:

- The link layer, as nrf-ll's modules re-exported at the crate's root (see [The link layer](#the-link-layer)).
- The host's AES seam (`host::Aes`, the hardware ECB behind `host::Ecb`, software AES in the tests).
- The cryptography of pairing: f4, f5 and f6 in `host::smp::toolbox`, over the AES-CMAC of the RustCrypto
  `cmac` crate, and P-256 key generation, Diffie-Hellman and public key checks in `host::smp::ecc`, from the RustCrypto
  `p256` crate behind the crate nrf-ble-p256 of this repository (`p256/`; see
  [Cryptography of pairing](#cryptography-of-pairing)).
- The security manager (`host::smp::Responder`): LE Secure Connections Just Works pairing as responder, with bonding and
  the identity keys both ways, as a state machine without input or output of its own. Once a pairing on a link bonded,
  a Just Works pairing on that link is refused with Authentication Requirements (0x03), as Zephyr's
  `update_keys_check` refuses to overwrite keys with an unauthenticated pairing: its key would differ from the bond the
  firmware stored, or refused to store, while the central kept it. Only Passkey Entry may replace the link's keys, and
  only without `require_mitm`; it is meant to upgrade a Just Works key, but replaces an authenticated key as well, as
  the link does not record which it holds. With `require_mitm`, every key of the link is already authenticated, and a
  second pairing on it is refused too. A pairing on a link that is already encrypted ends with the key refresh to the
  pairing's key as a first pairing ends with the encryption; only an encryption with the pairing's own key ends it, so a
  refresh with the bond's key that the central started before our `DHKey` check leaves the pairing waiting until its
  30 s timer ends the link, and gives no bond and no authenticated level. After a pairing that showed the central our
  public key failed, or lost its link, that central's Pairing Request gets Repeated Attempts (0x09) for a waiting
  interval that outlives the link: 2 s after its first failure, doubled with each further one up to 60 s, halved by
  each minute without one past the interval, and ended by a bond. The intervals are kept for the last 4 centrals that
  failed, by identity address where the link layer resolved the central's address, otherwise by its address on the
  air; every other central waits for one more interval, which the failures of centrals not in that table extend from
  the second on. So a central that keeps failing never keeps another from pairing, while one that changes its address
  at each attempt backs off as one central does, and all failed pairings together get about one try a minute for each
  entry and one more (80 bytes of RAM; see `host::smp`). A pairing that ends before our public key went out used up no
  key pair and starts no interval, so a central cannot lock others out of pairing with a cheap Pairing Failed. The
  P-256 multiplications are jobs it hands out for a task of their own; the 30 s timer is a deadline the engine drives.
  It is tested against a reference central built from the toolbox, octet for octet, with every refusal, failure and
  the timeout. With the feature `passkey` it is also a keyboard's Passkey Entry responder (see
  [Optional features](#optional-features)).
  Only LE Secure Connections with bonding pairs: a Pairing Request without the Secure Connections or the bonding bit is
  refused with Authentication Requirements (0x03), so a central that knows only legacy pairing cannot pair: Android
  before 6.0, Windows 8.x and early Windows 10, iOS and macOS from before LE Secure Connections, Linux before 3.19. Such
  a device pairs with a current system. Legacy pairing is left out because its Just Works and Passkey keys can be
  computed from a recorded pairing, and the link carries input. A request that does not ask for our identity keys is
  refused the same way: the bond could never reconnect, as a reconnection advertises from a resolvable private address
  that only our identity resolving key resolves.
- L2CAP (`host::l2cap`: the fixed channels, reassembly into one 72 octet buffer that is overwritten after each PDU, a dropped one
  too, as   are the engine's copy of the PDU and the run task's received fragment, fragmenting on demand), LE signalling
  (`host::signal`: the connection parameter update request and command rejects), with the feature `eatt` the credit
  based channels of the enhanced ATT bearers (`host::ecfc`), the ATT server at MTU 23, or up to 65 with the feature
  `att-mtu` (`host::att`; with `eatt` also Read Multiple Variable Length, Prepare and Execute Write and Multiple Handle
  Value Notifications, on the fixed channel and each enhanced bearer), and the GATT table (`host::gatt`: the `gatt!`
  macro, per-link CCCD state and the Database Hash of the specification, an AES-CMAC computed while the table is
  compiled; the table itself is the device's).
- Our identity (`host::identity`: the address and identity resolving key derived from the device secret and a variant, a
  slot and a 32-bit generation, the way the MX firmwares do for every generation below 256), advertising (`host::adv`:
  the advertising data writer, the pairing and reconnect modes with their phases, an optional directed first phase of a
  reconnection with the feature `directed-advertising`, high duty cycle, or low duty cycle with `extended-advertising`,
  and their setup of the link layer's accept list, resolving list and privacy) and the bond (`host::bond`: the record of
  the one central with its fixed 53 octet stored form; bits 5 to 7 of its flags hold the central's Client Supported
  Features bits 0 to 2, and the 50 octet form of version 1, with an 8-bit generation, still loads as the same bond).
- The engine (`host::engine::Engine`): all of the host's protocol state for one link, without futures. It takes the
  link layer's events and fragments, the time and the results of the P-256 jobs, and gives the fragments to send (pulled
  one at a time, the connection parameter request leaving one place of the link layer's queue free), the calls of the
  link layer, its next deadline, the jobs and the events for the application. It holds the peripheral latency off until
  discovery is over (see [Discovery](#discovery)), asks for the table's preferred connection parameters
  with the L2CAP request once ATT has been idle for 1.5 s, answers a key request for EDIV 0 and Rand 0 only, with the
  pairing's key or the bond's for the bonded central, restores the bond's client characteristic configuration only once
  the link is encrypted with the bond's key (a descriptor the client wrote on the link before keeps what it wrote, and
  the bond records it), builds the bond from the pairing and keeps its subscriptions up to date,
  and ends a link that is not encrypted in time, whose pairing failed or timed out, or that is not encrypted and
  got its Pairing Request refused; an encrypted link whose request is refused goes on with its key.
- The async glue (`host::Host`, `host::Conn`): a static `Host` whose engine sits behind a mutex that holds no
  interrupts off, never a critical section: Embassy's `PanicRawMutex`, which panics when it is locked again from inside
  its own lock, or from an interrupt handler that preempts the thread holding it. `Host::run` waits for the link layer, the next deadline, room in the link layer's queue while output
  waits, or a wake-up; `Host::crypto` runs the P-256 jobs with the firmware's watchdog hook before each multiplication
  and a yield between jobs, only where a pairing needs them (see [Pairing timing](#pairing-timing)); `Host::advertise`
  waits for the key pair before pairable advertising, runs the schedule's phases and keeps or ends a link that arrives
  after its future was dropped;
  `Conn::notify` paces by acknowledgement, with at most `engine::Config::notify_depth` fragments in flight (two by
  default, three with `Config::with_notify_depth(3)`, which queues a button or key report behind the two movement
  reports before it at no RAM cost, as the link layer's queue is the same: on the nRF52 chips it rides their connection
  event if the central keeps the event open (MD), while the nRF51 sends one new PDU per event, so there it only waits
  in the queue for a later event) and one place of the queue kept free. The link layer is reached through the
  `host::Port` trait, which `link::Link` implements; the host tests drive the whole host over a stand-in link layer.
  The module documentation of `host` shows how a device's firmware wires it.

### Discovery

The engine holds the peripheral latency off from the connection until discovery is over, then reports
`ConnEvent::Ready` and lets the latency go: Linux reconnects with the latency it stored, and every ATT round trip would
otherwise wait for it. BlueZ creates its input device only once it has the Write Response to the last input report
configuration write, and drops reports before it, so discovery counts as over:

- once the central acknowledged that Write Response and ATT has been idle for `INPUTS_IDLE` (100 ms) since;
- without such a write, once ATT has been idle for `READY_IDLE` (1 s) on the encrypted link;
- at the latest `READY_MAX` (10 s) after the encryption, for a client whose ATT traffic never pauses that long, such as
  a tool that reads a value more often than once a second: chosen far longer than a discovery, which takes a few
  seconds with the latency held.

A bonded reconnection takes the first path too: BlueZ gives each connection a new GATT client, whose first
notification registration of a characteristic writes its descriptor (`register_notify` in `shared/gatt-client.c`),
and HoG reads each input report's descriptor, then registers (`ccc_read_cb` in `shared/hog.c`: "Enable notifications
regardless, as the HID Device may not persist them"), so the bond's restored subscriptions never spare the write and
a shorter idle for them would gain nothing with BlueZ. The 1 s fallback is for a table without input reports or a
central that writes none of their descriptors.

### Service Changed

A table whose layout can change, as a firmware update may change it, declares the Service Changed characteristic
(0x2A05, indicate only, no value, open, with its client characteristic configuration) first in the GATT service, after
only services whose layout never changes, so its handles never move; `gatt::Db::new` refuses it anywhere else. It is
the only characteristic that may indicate: the host sends no other indication, and `gatt::Db::new` refuses `indicate`
on any other. The host then keeps each bonded client's change-aware state (Core, Vol 3, Part G, 2.5.2.1) in its bond, as the first four
octets of the Database Hash the client last learned (`Bond::layout`, stored in octets 49 to 52). A table with Service
Changed and the Database Hash (0x2B2A) also declares the Client Supported Features (0x2B29, read and write, open,
`gatt::Value::ClientFeatures`) in its GATT service, with or without the feature `eatt`: the specification asks such a
server to serve Robust Caching, which the client asks for with bit 0 of them, and `Host::new` refuses the table
without them. The client's features (bits 0 to 2 of the octet it writes) are kept for the link and in the bond, flags
bits 5 to 7: a client may add bits but never clear one (Value Not Allowed, 0x13), a reconnection adds the bond's bits
to those written before the encryption, and only a change makes a `ConnEvent::BondUpdated`, so BlueZ's write on every
connection costs no flash write. Once a reconnection is encrypted with the bond's key and the bond keeps another
layout than the table's, the client is change-unaware:

- the Service Changed indication for handles 0x0001 to 0xFFFF goes out on the fixed channel as soon as the client
  enabled it, restored from the bond or written on the link, once per link, as Zephyr sends it on such a reconnection;
- a client that set Robust Caching gets Database Out Of Sync (0x12) for each request that names attribute handles
  (Read, Read Blob, Write, with `eatt` Read Multiple Variable Length and Prepare Write, Read By Type but for includes,
  characteristic declarations or the whole range), and its Write Commands are ignored, as in Zephyr; discovery by
  group, Find Information and the Database Hash's read over the whole range, as BlueZ makes it, are served;
- a client that set Robust Caching gets no notification, which `Conn::notify` and `Conn::notify_multiple`
  refuse with `NotifyError::ChangeUnaware`, as Zephyr's `bt_gatt_notify_cb` does; a client without Robust Caching is
  notified as before, as in Zephyr, since one that never enabled the indication would otherwise get none again.

The client becomes change-aware when it confirms the indication, which counts for a client with Robust Caching only
while no enhanced bearer is open, as in Zephyr, or, with Robust Caching, when it read the Database Hash or got the error
on the fixed channel alone and then sends another request of any kind, as the specification has it (Zephyr counts
only the requests it gates and Read By Type). Each bearer gives the error once, as the specification asks
and Zephyr counts it for each channel; while an enhanced bearer is open, a later such request on a bearer that gave it
is served and the client stays change-unaware until it read the hash. Zephyr answers that request with nothing, which
leaves it to the 30 s transaction timeout; the bearer carries one request at a time, so it came after the client learned
on that bearer that its cache is invalid. A bearer opened anew gives the error once again. The bond then records the
table's layout and `ConnEvent::BondUpdated` hands it to the firmware to store. A bond made under a table without Service
Changed is taken as change-unaware, its subscriptions moved to the places the new descriptor gives them
(`Bond::for_table`). Its client never enabled the indication, which the table did not have, so the indication cannot
tell it: only a client that reads the Database Hash on reconnection, as BlueZ does, finds the change and discovers
again. A client that caches the table of a bonded device without reading the hash, as Windows and macOS may, keeps its
old handles, and when adding Service Changed moved them, it has to pair again once. The indication tells any client that
enabled it. The indication is an ATT transaction, which the client's confirmation is to complete within 30 s
(`ATT_TIMEOUT`); without one the transaction fails as in Zephyr: the fixed channel sends and takes no more ATT PDUs, the
enhanced bearers serve on until the link ends with Remote User Terminated (0x13), and the client stays change-unaware,
so the next link sends the indication again.

## Optional features

The chip is one of the features `nrf52832` (the default), `nrf52833` and `nrf51`; for another than the default, build
with `default-features = false`. Every other feature is off by default, so a device without it builds exactly as
without the feature. The host's own:

- **`param-requests`**: the firmware drives its own connection parameter policy. `Conn::request_params(range)` sends
  an L2CAP Connection Parameter Update Request (`RequestError::Busy` while one waits for its response, at most 30 s,
  `Gone` once the link ended, `Invalid` out of the specification's ranges), and `ConnEvent::ParamsRejected` reports a
  rejection, of the engine's own request of `Config::params` too. An accepted request has no event:
  `ConnEvent::ParamsUpdated` follows once the central updated the link. A request of the application stands in for the
  engine's own on that link, so the two never race. A fallback range or a second request for the latency is the
  firmware's, with its own timers and `Conn::info`.
- **`key-missing`**: in reconnection mode, a central that asks to encrypt with a key the host does not have gets the
  negative reply, and the link then ends at once with reason 0x05 and `ConnEvent::KeyMissing`, instead of at
  the schedule's security deadline. A pairable link goes on, as the central may still pair.
- **`passkey`**: LE Secure Connections Passkey Entry as responder, for a keyboard. `Config::with_security(
  Security::new(IoCapability::KeyboardOnly, require_mitm))` answers with IO capability 0x02 and `AuthReq` 0x0D; a
  central with a display or a keyboard pairs with Passkey Entry, one without input or output with Just Works, or is
  refused with Authentication Requirements (0x03) when `require_mitm` is set, as is then any pairing on a link whose
  pairing bonded, so the central's key never diverges from the bond the firmware stored, or refused to store.
  `ConnEvent::PasskeyRequested` asks for the six digits the central displays, which the firmware gives with
  `Conn::enter_passkey(Some(passkey))`, or `enter_passkey(None)` to refuse (Passkey Entry Failed, 0x01). The twenty
  rounds of commitments follow the Core specification, volume 3, part H, section 2.3.5.6.3: a wrong passkey fails with
  Confirm Value Failed (0x04) in the round of its first wrong bit. The Diffie-Hellman job runs while the user types. The
  30 s timer runs while the user types, from our public key, the PDU queued last (the Core specification, volume 3, part
  H, section 3.4, restarts it only when a PDU is queued), so it bounds the pairing also on a link that is already
  encrypted. The bond of a Passkey Entry pairing is `authenticated`, and a link encrypted with it, or with that
  pairing's key, has `Sec::Authenticated`: the table may then hold attributes that need it (`authenticated` in `gatt!`),
  which `Host::new` refuses with a configuration that cannot pair with Passkey Entry. Keypress Notifications are never
  asked for; those of a central are ignored. It is tested against the reference central with known passkeys, end to end
  through the host, with every failure, the timer and the toolbox's sample data of f4, f5 and f6.
- **`att-mtu`**: the ATT server answers an Exchange MTU Request with 65 instead of 23 (`att::ATT_MAX`), and the fixed
  channel's ATT MTU becomes the smaller of the client's and 65, at least 23, from the next request on. BlueZ offers 517,
  so in its first discovery after pairing a Read or Read Blob Response carries up to 64 octets of a value, a Find
  Information Response up to 15 entries of 16-bit UUIDs and a Read By Type Response up to 9 characteristic declarations,
  each in up to three link layer fragments, or with `data-length` in one: a Report Map of 167 octets takes 3 reads
  instead of 8. A reconnection with a cached table reads little and gains little. Notifications stay within 20 octets
  and one fragment, and a dynamic value within 22 octets (`gatt::DYNAMIC_MAX`). The engine's response slot grows from 23
  to 65 octets. `att::Server::handle` then takes a slot of `att::ATT_MAX` octets. Runs on the mouse: BlueZ's Exchange
  MTU of 517 gets 65.
- **`eatt`** (implies `att-mtu`): Enhanced ATT as responder. A central opens enhanced bearers with L2CAP's Enhanced
  Credit Based Flow Control mode on SPSM 0x0027 (`host::ecfc`): our CIDs from 0x0040, MTU 65, MPS 67 and 256 credits,
  topped up once 128 are used. A link has 1 enhanced bearer, or up to 2 to 5 with `eatt-bearers-2` to
  `eatt-bearers-5` (`ecfc::BEARERS`, the highest one enabled). Each bearer answers ATT requests, one at a time, with its
  ATT MTU (the smaller of 65 and the central's MTU) and in K-frames that each take one of the central's credits;
  between two K-frames other PDUs may go, and the bearers take turns. Each bearer joins an SDU the central splits over
  several K-frames in a buffer of its own, as Zephyr keeps one for each channel, so the split SDUs of several bearers
  may come interleaved. Notifications stay on the fixed channel, which
  serves as without the feature, Exchange MTU included (an enhanced bearer answers it with Request Not Supported). A
  Credit Based Connection Request that arrives before the link is encrypted with the host's key, as BlueZ sends it on
  every reconnection, waits for the encryption; it is refused for security (Insufficient Encryption to the bonded
  central, Insufficient Authentication to another) if the encryption fails, or 2 s after the first waiting request
  arrived while neither a key went to the link layer nor a pairing runs. Linux then encrypts, or pairs, and asks again;
  this refusal is never sent on an encrypted link, where Linux would ask for a pairing with protection against a man in
  the middle. A request of two or more source CIDs not in ascending order gets Insufficient Resources with every
  destination CID 0: Linux 7.3 sends its CIDs in that order, newest first, and binds the destination CIDs of the answer
  to its channels shifted by one, so any bearer it opened would be crossed. With BlueZ's `[GATT] Channels`:

  | Channels | Request | Bearers |
  |---|---|---|
  | 1 | none | none |
  | 2 | 1 source CID | 1, after the encryption on a reconnection |
  | 3 to 6 | 2 to 5 source CIDs, not ascending | none: Insufficient Resources, and every channel is gone at once (no 40 s wait); the fixed channel serves on |

  The exception: a request with nothing leading to the encryption within 2 s, as on a plain `connect` without `pair`, is
  refused for security, and after the encryption Linux sends one request for each channel, all at once, which open as
  many bearers as the build has, each correctly bound, and refuse the rest with Insufficient Resources. A central that
  names its source CIDs in ascending order, as Zephyr and Android do, gets as many bearers as the build has in one
  request. The setting is global: it also offers EATT to other devices of the computer. The table declares
  the Client Supported Features (0x2B29, read and write) and the Server Supported Features (0x2B3A, read) in its GATT
  service, each without encryption, with `gatt::Value::ClientFeatures` and `gatt::Value::ServerFeatures`; `Host::new`
  refuses a table without them, and a table that declares the Server Supported Features without the feature does not
  build. A firmware lists those under `#[cfg(feature = "eatt")]` (the `gatt!` macro takes one `#[cfg]` on a `char`
  without descriptors), which changes the table's hash, so BlueZ discovers it again once; a table with Service Changed
  declares the Client Supported Features in every build (see [Service Changed](#service-changed)), where they are kept
  as described there. The server serves Read Multiple
  Variable Length (0x20), Prepare and Execute Write for one value of up to 22 octets (`att::PREPARE_MAX`; anything else
  gets Prepare Queue Full, 0x09), and `Conn::notify_multiple` sends a Multiple Handle Value Notification (0x23) of two
  values or more in one PDU of 23 octets to a client that set bit 2 of its features (`NotifyError::Unsupported`
  otherwise). Robust Caching (bit 0) matters only for a table with Service Changed (see
  [Service Changed](#service-changed)): a change-unaware client that set it gets Database Out Of Sync (0x12).

The link layer's, which this crate passes on to nrf-ll (its readme describes what each does in the link layer), with
what they change in the host:

- **`directed-advertising`**: a reconnection schedule may start with `Phase::directed(adv::DIRECTED_MAX)`, high duty
  cycle directed advertising to the bonded central, to a resolvable private address made with its key if it sent one
  (see [A device](#a-device)), or with `extended-advertising` low duty cycle directed advertising every 20 ms.
- **`extended-advertising`**: Bluetooth 5 extended advertising in place of legacy advertising, for centrals that scan
  with the extended commands (Linux with a Bluetooth 5 adapter): up to 245 octets of advertising data (239 when
  directed; 242 and 236 on the nRF51) and no scan response, so `Content::data` puts the TX power level and the
  complete name in the advertising data. The secondary channel runs on LE 1M, or on the nRF52 chips on LE 2M with
  `Advertising::with_secondary_phy(Phy::M2)`, half the airtime for a central that takes it; the nRF51 stays on LE 1M.
- **`data-length`** (nRF52 chips only): payloads of up to 251 octets each way, about 1.5 KB more static RAM. The host
  then hands the link layer each outgoing PDU of up to 251 octets as one fragment, which the link layer cuts to the
  link's data length: a 65-octet ATT response or the SMP public key goes in one packet to a central that takes it.
- **`event-timing`**: `Link::next_connection_event(epoch)` tells when the link layer listens next and until when a
  fragment queued then still goes out at that event, for a firmware that takes its input just before an event, such as
  a mouse that reads its sensor in time for the report to ride the coming event. A firmware reaches it through
  `Host::port()`.
- **`coded-phy`** (nRF52833 only; the build stops without the chip feature `nrf52833`): LE Coded, long range with
  S=8 and S=2, on links and with `extended-advertising` on the primary and secondary advertising channels
  (`Advertising::with_primary_phy`, `with_secondary_phy`). Not yet tried on hardware.
- **`defmt`**: logs, and `defmt::Format` for the public types (see [Using it](#using-it)).

A firmware enables the features it needs: a mouse, for example, `param-requests` and `key-missing`, a keyboard also
`passkey`.

### Cost

Against a build without the feature (flash of a firmware's release build; static RAM). The nRF52833 builds the same
code as the nRF52832; its costs have not been measured separately.

| Feature | nRF52832 | nRF51 |
|---|---|---|
| `att-mtu` | +0.3 to 0.5 KB flash, +40 B RAM | +0.3 to 0.5 KB flash, +40 B RAM |
| `eatt` | +296 B RAM, about +150 B per further bearer (its channel, response slot and buffer of a split SDU) | the same |

The link layer's features cost what they add to nrf-ll; `data-length` about 1.5 KB of static RAM.

## The link layer

The link layer is the crate [nrf-ll](https://github.com/kufuchs1/nrf-ll), a dependency of this one without its HCI transport: its feature `hci`
stays off, so neither `bt-hci` nor `embedded-io` is built and its resolving list holds two entries, of which the host
uses one, the bonded central's or, while pairing, an entry with our key alone. This crate re-exports nrf-ll's modules at
its root, `advertiser`, `channel`, `clock`, `connection`, `controller`, `crypto`, `health`, `link`, `maintenance`,
`pdu`, `power_control`, `radio` and `rng`, and its masks `PPI_CHANNELS` and `PPI_GROUPS`. A firmware sets the chip and
the link layer's features on this crate (see [Optional features](#optional-features)), which passes them on.

The host reaches the link layer through `host::Port`, which `link::Link` implements over the `link::Shared` the link
layer task (`controller::run`) and the host share:

- **Epochs:** each link has an `Epoch`, which `Event::Connected` and `Link::info` carry. A call for a link that ended
  returns `Error::Gone` and has no effect on the next link.
- **Events and data:** `Link::next(&mut acl)` returns `Rx::Event` and `Rx::Acl`, which leaves the fragment in `acl`.
  `Event::Connected` comes before the first received fragment of its link and `Event::Disconnected` after its last, and
  after every outcome the link layer held back for want of room. Each `AclIn` tells whether the PDU was received
  encrypted, set when the link layer received it, so a security check does not depend on when the host learns of the
  encryption. The link layer's `Event`, `Rx` and `link::Error` are not exhaustive: the host takes the variants it
  needs and ignores the rest.
- **Sending:** `try_send` queues one fragment of up to 27 octets (251 with `data-length`), `tx_room` gives the free
  room, `tx_room_changed` waits until the link layer took a fragment or the central acknowledged some, and `in_flight`
  counts the fragments the central has not acknowledged, which bounds the notifications in flight. It reads 0 once the
  link ended, so the host checks after it that the link still runs: the end of a link acknowledges nothing, and no
  `ConnEvent::Bonded` comes for a link that ended before the central acknowledged our identity.
- **Link information:** `Link::info` gives the central's address on the air with its type, its resolved identity
  separately, our own address on the air and the parameters: pairing uses the addresses on the air.
- **Long term key:** `ltk_reply` takes the key least significant octet first. Answered without a key, the start of the
  encryption is rejected with PIN or Key Missing (0x06) and the link stays unencrypted; the link layer reports no
  encryption change for that rejection, which is the host's own answer, as Zephyr's controller does, so the engine
  takes the failed start itself when it answers: with `key-missing` it ends a reconnection at once, it refuses the
  enhanced bearer requests held for the encryption, and a pairing goes on. Without a key for a key refresh the link
  layer ends the link with 0x06 instead, which the host learns from `Event::Disconnected`.
- **Connection parameters:** the host checks a range with `ParamRange::is_valid` before it sends the L2CAP request
  (`param-requests`), as the link layer checks its own requests.

The rest of the link API, the link layer's behaviour on the air, its logs and the notes on each chip are in nrf-ll's
[readme](https://github.com/kufuchs1/nrf-ll#readme) and its module documentation.

## Crypto for the host

The host can take its random numbers from the hardware generator (the link layer's `rng::fill`) and AES-128 from the
hardware AES (the link layer's `crypto::encrypt_block`, the ECB). The resolvable private addresses and the identity
resolving keys use the ECB as well. It shares its AES core with the link encryption, which aborts it during a radio
event: each block runs with interrupts off and is retried after an abort, once the link layer has handled the event.
The CPU sleeps until the ECB ends, woken by its pending interrupt; keep the `ECB` interrupt disabled in the NVIC.

### Cryptography of pairing

No cryptographic algorithm of pairing is our own: P-256 is the RustCrypto `p256` crate, AES-CMAC the RustCrypto `cmac`
crate, AES the hardware ECB (the `aes` crate in the host tests). What stays ours is what the Core specification
writes on top of them, and the drivers: the formulas of f4, f5, f6 and of ah, the address hash of resolvable private
addresses in the link layer's `crypto` (which key, which message, which octets of the result; volume 3, part H,
section 2.2), the byte order of the PDUs, the protocol checks of the central's key,
and the ECB, CCM and RNG drivers (the link layer's `crypto` and `rng`).

P-256 (`host::smp::ecc`, `p256` with `arithmetic` and `ecdh`, without `precomputed-tables`, through nrf-ble-p256):

- nrf-ble-p256 ([`p256/`](p256/readme.md)), a crate of this repository and a path dependency of nrf-ble, is the only
  crate that uses `p256`. Its API is not generic (byte arrays and two opaque key types, no type parameters, no
  closures, no type of `p256` in a signature) and its four entry points are `#[inline(never)]`, so the generic point
  arithmetic of `primeorder` and `elliptic-curve` that `p256` reaches its multiplication through is compiled in that
  crate, not in nrf-ble: a firmware sets its opt-level with a profile override of nrf-ble-p256 (below), and nrf-ble
  and nrf-ll each keep the firmware's unless it overrides theirs per package too. nrf-ble keeps the protocol around it: the checks of the debug key and our
  own key, the watchdog hook before each multiplication, overwriting the caller's octets, and its API.
- The private key is `SecretKey::from_bytes` of 32 octets from the RNG, which refuses zero and anything not below the
  order of the curve (the caller then draws again); the public key is `SecretKey::public_key`, the Diffie-Hellman key
  `SecretKey::diffie_hellman`, whose X coordinate is the key f5 takes.
- The central's public key is decoded with `AffinePoint::from_coordinates`, which refuses a coordinate not below the
  field prime and a point off the curve, and `PublicKey::from_affine`, which refuses the identity. P-256 has a cofactor
  of 1, so any other point has the prime order and needs no subgroup check: an invalid curve attack has no point to
  start from. On top of that, as the specification asks, the key is refused when it is the debug public key or our own
  public key, or the negation of either (by X; volume 3, part H, section 2.3.5.6.1). A refused key costs
  no multiplication.
- Both multiplications are `ProjectivePoint::mul` of the `primeorder` crate: a fixed window of signed radix 16
  digits, a table of 1 to 8 times the point read in full for every digit and selected with the constant time
  operations of `subtle`, and the complete addition formulas of Renes, Costello and Batina, which have no exceptional
  case to branch on.
- What the crates claim of themselves, from their README files (`p256` and `primeorder` 0.14.0, `crypto-bigint`
  0.7.11): the arithmetic of `p256` and `primeorder` "has never been
  independently audited"; it is designed so that the operations that depend on a secret run in constant time, but
  whether the generated machine code is constant time "has not been thoroughly assessed". `crypto-bigint`, the integer
  arithmetic below them, was audited by NCC Group without significant findings, in a version much older than the one in
  use.
- Machine code checks: the CI of `crypto-bigint` runs `cargo checkct` (BINSEC) on thumbv6m and thumbv7em, among other
  targets, over the functions its `checkct/driver` names: limb carries and borrows, leading and trailing zeros,
  modular subtraction, the carries of wide multiplication and squaring, Montgomery multiplication and squaring,
  modular inversion, division and remainder, `mul_mod_special` and exponentiation. These are the building blocks the
  P-256 field of `p256` uses, compiled in the driver. Not checked that way: the field and scalar functions of `p256`
  built from them (`p256/src/arithmetic/field/field32.rs` on both chips), the table selection
  (`LookupTable::select`) and the point formulas of `primeorder`, and the code a firmware's build makes of all of it.
  Nobody has checked the machine code of this path on our builds.
- Multipliers: the field multiplication is `MULS` on the nRF51 and `UMULL`, `UMLAL` and `UMAAL` on the nRF52832. The
  Cortex-M0 Technical Reference Manual (ARM DDI 0432C, section 3.3, instruction set summary) gives `MULS` 1 or 32
  cycles, by the multiplier the chip maker built in; either way the count does not depend on the operands. The
  Cortex-M4 Technical Reference Manual (ARM DDI 0439B, section 3.3, table 3-1) gives the long multiplies one cycle,
  without the early termination of the Cortex-M3. Which multiplier the nRF51 has is not stated in the Nordic
  documents at hand; the times below assume the single cycle one.
- Wiping: `SecretKey` and the `SharedSecret` of the Diffie-Hellman key overwrite themselves when dropped, and the
  caller's random octets are overwritten at once. Nothing else is overwritten. These stay on the stack of the thread
  that ran the job, until something else writes over them: the copy of the private key as a scalar that
  `SecretKey::public_key` and `SecretKey::diffie_hellman` make (`NonZeroScalar`, which is `Copy` and does not overwrite
  itself), the recoded digits and the table of multiples of each multiplication, and in the Diffie-Hellman the shared
  point, projective and affine, whose X is the Diffie-Hellman key. A firmware that wants them gone can overwrite the
  part of its crypto task's stack the job used, after each job.
- Emulated, a multiplication takes about 3.3 s on the nRF51 (16 MHz) and 234 ms on the nRF52832 (64 MHz) with the
  overrides below, and about 2.7 s and 122 ms with nrf-ble-p256 and the five crates at opt-level 3; not measured on
  the chips yet. The firmware's watchdog hook runs right before each multiplication.

AES-CMAC (`host::smp::toolbox`, `cmac` 0.8.0 with `zeroize`): the CMAC of RFC 4493 from the crate, over an
adapter that implements the block cipher traits of the `cipher` crate for one key and hands each block to
`host::Aes::encrypt`, the hardware ECB in the firmware. The crate overwrites its chaining value and pending block when
dropped, the adapter its copy of the key. The host tests check the adapter against FIPS 197, the CMAC against the four
examples of RFC 4493 with every split of the message, and f4, f5 (with its key T), f6 and ah against the sample data
of volume 3, part H, appendix D; P-256 against the debug key pair and data sets 1 and 2 of volume 2, part G,
section 7.1.2, with the hook, the wiping and every refusal of the central's key (debug, own, negated, off the curve, a
coordinate not below the field prime). nrf-ble-p256's own tests (`cargo test -p nrf-ble-p256`) check its API against
the same data sets both ways, edge scalars and 64 seeded random scalar pairs against `p256` used directly, and the
refusal of a coordinate not below the field prime on either axis whose reduced value would be a point of the curve.

A firmware that uses nrf-ble needs, in its own Cargo.toml (profile settings and patches apply only in the workspace
being built, so nrf-ble cannot set them; a profile that inherits `release` inherits them):

```toml
[profile.release.package.nrf-ble-p256]
opt-level = "z"
[profile.release.package.p256]
opt-level = "z"
[profile.release.package.primeorder]
opt-level = "z"
[profile.release.package.primefield]
opt-level = "z"
[profile.release.package.crypto-bigint]
opt-level = "z"
[profile.release.package.elliptic-curve]
opt-level = "z"

[patch.crates-io]
cipher = { git = "https://github.com/RustCrypto/traits", branch = "master" }
```

To keep every crate on its branch, a firmware also patches the rest of what `cmac` and `ecdh` bring in, as nrf-ble's
own list does: `inout`, `dbl` and `block-buffer` from RustCrypto utils, `digest`, `hmac` and `hkdf`.

### Pairing timing

An LE Secure Connections pairing needs two P-256 multiplications: our key pair (the generator times a fresh private
key) and the Diffie-Hellman key. Each blocks the thread executor for its whole length; emulated, by build, about 2.7 s
to 3.3 s on the nRF51 and about 120 ms to 235 ms on the nRF52832 (above). Not measured on the chips yet.

What blocks and what does not, during a multiplication:

- The link layer runs in its interrupt executor and is not held up: connection events, acknowledgements,
  retransmissions, the supervision timeout and the answers to the central's LL procedures go on, and its
  timing does not change. Its event queue holds 6 events and the connection 3 more for the time the host is blocked;
  a newer report of the connection parameters, the PHYs or the data lengths takes the place of one of its kind that
  waits, so that updates of the central go on meanwhile, and the host still gets one parameter event per update.
- Everything in thread mode waits: the run task (ATT responses, the LTK reply to an encryption request, signalling,
  the queueing of fragments), `Conn::notify` and the application's own tasks of the thread executor, with whatever
  input they scan. A firmware whose input must not wait (a keyboard's matrix scan, which must not miss a short press)
  runs it in an interrupt executor above thread mode and below the link layer's, so it preempts the multiplication.

So the multiplications run only where a pairing needs them:

- The key pair, when `Host::advertise` is called in pairing mode and none is ready, before it advertises, so no
  central waits for it.
- The Diffie-Hellman key, once our public key and confirm value are queued; with Passkey Entry, while the user types.
- A new key pair after a pairing that used ours ended without a bond (failed by either side, timed out or cut by the
  end of the link), while the engine is pairable, from 32 fresh octets of the RNG as for any key pair. The engine ends
  a link whose pairing failed, so this runs while that link ends, and the next pairable call advertises at once (the
  failed central's Pairing Request answered with Repeated Attempts until its waiting interval is over). Never
  during a pairing; a pairing that starts before it is done waits for it.

Nothing else is computed. A reconnection computes nothing, so a device that wakes from System OFF and reconnects gets
its LTK reply at once (the presentation remote must have the link encrypted within 3 s of the press that woke it). The
link after a bond computes nothing either, while the central discovers the table and the application sends its first
input; the next pairing needs pairable advertising again, which makes its key pair before it advertises.

A key pair serves one pairing at most: it becomes the pairing's when its public key is queued for the central, and
from then on the Diffie-Hellman job takes it or the end of the pairing drops it, which overwrites its private key. A
pairing that ends before our public key went out (the central's key refused, the pairing failed or the link ended
earlier) leaves the key pair ready, as nothing of it was shown, and the next pairing shows it. The Core specification
(volume 3, part H) does not require a new key pair for each pairing; the security manager makes one anyway, so no two
pairings, of different centrals or two attempts of one, see the same public key, and no private key outlives its
pairing.

The cost: one multiplication more after each pairing that showed our public key and failed, and none otherwise. RAM:
64 bytes in the security manager and 12 for a signal of the host.

## Wiring the link layer

The link layer takes the radio, TIMER0, RTC0, the RNG, the ECB and the CCM, and on the nRF52 chips TIMER1 for its
turnarounds, and owns the Embassy tokens of its PPI channels and groups, so no Embassy driver can have them:
`clock::Ppi` for `Clock::new`, `clock::CalibrationPpi` for `clock::calibrate_rc` and `radio::Ppi` for `Radio::new`.
`nrf_ble::PPI_CHANNELS` and `nrf_ble::PPI_GROUPS` hold every channel and group it uses on the chip built for, as bit
masks, so a firmware that uses PPI checks its own channels and groups against them in a const assert. On the nRF52
chips:

```rust
use nrf_ble::{clock::{self, Clock}, radio::{self, Radio}};
let radio_ppi = radio::Ppi::new(p.PPI_CH4, p.PPI_CH5, p.PPI_GROUP4, p.PPI_CH25);
let radio = Radio::new(p.RADIO, p.TIMER1, radio_ppi, p.RNG);
let clock_ppi = clock::Ppi::new(p.PPI_CH0, p.PPI_CH1, p.PPI_CH20, p.PPI_CH21, p.PPI_CH26, p.PPI_CH27, p.PPI_GROUP1);
let clock = Clock::new(p.TIMER0, p.RTC0, clock_ppi);
let calibration = clock::calibrate_rc(p.TEMP, clock::CalibrationPpi::new(p.PPI_CH3, p.PPI_GROUP0));
```

Keep the `RADIO`, `TIMER0`, `TIMER1` and `ECB` interrupts disabled in the NVIC: the link layer and the ECB wait on
them as pending events. Bind and enable `RNG` to `rng::on_interrupt`, `TEMP` to `clock::on_temperature_interrupt` and
`CLOCK_POWER` to `clock::on_clock_interrupt`, or the RC calibration waits forever for its first temperature. Run the
link layer task, `controller::run`, in an interrupt executor above every other task, so nothing delays its answer
within the 150 µs interframe space. Flash writes go through `maintenance::acquire`, which parks the radio between two
radio events. nrf-ll's readme and its `clock` and `radio` modules describe what each of these does.

### nRF52833

Build with `default-features = false, features = ["nrf52833"]`; without `default-features = false` the build stops in
nrf-pac's build script. The link layer runs the same code as on the nRF52832; nothing of it has run on an nRF52833
yet. Only its build has `Link::set_max_tx_power`, which raises the transmit power's ceiling from +4 dBm up to +8 dBm
for the links that start afterwards: above +4 dBm the radio needs supply headroom on the board, and the product's
regulatory approval must cover the power. With `coded-phy` (`features = ["nrf52833", "coded-phy"]`), `radio::Ppi::new`
takes `PPI_CH18` as its fifth token, and `PPI_CHANNELS` holds channel 18.

### nRF51

Build with `default-features = false, features = ["nrf51"]`. The nRF51 has no LE 2M, no data length extension
(`data-length` does not build for it) and no fast ramp-up; its radio times its turnarounds itself, so `Radio::new`
takes only `RADIO` and `RNG`, and the clock takes channel 9 in place of the FORK registers the nRF51 lacks. The firmware
tells the link layer which crystals the board has before anything else starts the high frequency crystal (keep
Embassy's `hfclk_source` internal); `Clock::new` takes a 16 MHz crystal and the RC oscillator:

```rust
use nrf_ble::clock::{self, Clock, HighFrequency, LowFrequency};
let config = clock::Config::new()
    .high_frequency(HighFrequency::Mhz32)
    .low_frequency(LowFrequency::Crystal { ppm: 50 });
let ppi = clock::Ppi::new(p.PPI_CH0, p.PPI_CH1, p.PPI_CH9, p.PPI_GROUP1);
let clock = Clock::with_config(p.TIMER0, p.RTC0, ppi, config);
```

Bind the link layer's interrupt executor to `SWI0`. The Cortex-M0 has two priority bits, but Embassy builds the nRF51
with three, so `P0` and `P1`, `P2` and `P3`, `P4` and `P5`, and `P6` and `P7` are the same level: the link layer must be
in a higher pair than everything else, such as `P2` over `P4`. A P-256 multiplication takes about 3 s there (see
[Pairing timing](#pairing-timing)). Embassy assumes 128 KB of flash on the nRF51, so its `Nvmc` cannot write the upper
half of an nRF51802's 256 KB.

## Using it

```toml
[dependencies]
nrf-ble = { git = "https://github.com/kufuchs1/nrf-ble", branch = "main" }
# On an nRF52833:
# nrf-ble = { git = "https://github.com/kufuchs1/nrf-ble", branch = "main", default-features = false,
#     features = ["nrf52833"] }
# On an nRF51:
# nrf-ble = { git = "https://github.com/kufuchs1/nrf-ble", branch = "main", default-features = false, features = ["nrf51"] }
```

Enable the `defmt` feature for logs, and on the nRF52 chips `data-length` for payloads of up to 251 octets. That feature
costs about 1.5 KB more static RAM, which on the nRF52832 comes out of the stack; without it the link layer answers a
central's data length request with the 27-octet default. The host's `param-requests`, `key-missing` and `passkey` are
described in [Optional features](#optional-features); they work on both chips.

With `defmt`, the error enums (`host::RequestError`, `host::NotifyError`, `host::PasskeyError`,
`host::AdvertiseError`, `adv::Error`, `adv::Overflow`, `att::NotifyError`, `ecc::KeyError`, `link::Error`),
`link::Event` and the structs it carries (`link::Epoch`, `link::ConnectionParams`, `link::ParamRange`), `gatt::Sec`,
`l2cap::Channel`, `signal::Outcome`, `smp::IoCapability` and `engine::Unclaimed` implement `defmt::Format`, for a `{}`
placeholder: `info!("notify: {}", error)`. Other types are logged through their fields or accessors. The crate's own
lines log at `info` and, for failures, refusals and timeouts, at `warn`: a firmware keeps them with `nrf_ble=info` in
its `DEFMT_LOG`, and the link layer's, which nrf-ll logs under its own name, with `nrf_ll=info`.

At boot the link layer logs `nrf-ll <commit>: part, variant, package` when the radio is created, and the host logs
`nrf-ble <commit>` when `Host::run` starts: the commits of the two crates the firmware was built with (`git describe
--always --dirty` in each crate's directory, through a local path or Cargo's checkout of the git dependency; `unknown`
without git). The radio's, the advertising's and the connection's logs are the link layer's; nrf-ll's readme names
those to watch on a new board.

The crate needs a nightly toolchain, which its [`rust-toolchain.toml`](rust-toolchain.toml) names, and so does a
firmware that uses it: [`src/lib.rs`](src/lib.rs) enables the unstable const trait implementations of the standard
library (`const_trait_impl`, `const_cmp`, `const_option_ops`, `const_try` and their kin), so that its `const fn`s use
the methods of `Option`, `Result`, `Ord` and `TryFrom` and `?` instead of matches and casts. Beside them it enables
default values on struct fields (`default_field_values`: each starting value stands at its field, and the constructors
of `Engine` and `Responder` name only what varies), `saturating_cast` and `truncate` (`integer_casts`,
`integer_widen_truncate`) for the conversions that saturate or cannot lose bits, `split_array_ref` (`split_array`) for
the front of a fixed array, such as the X coordinate of a public key, with no `Option` that cannot be `None`, and
`#[rustc_unroll(never)]` (`loop_hints`) on one loop of the host, which keeps it rolled: the coordinate flip of pairing's
public keys. Its documentation, built with rustdoc, marks each item behind a Cargo feature with that feature
(`doc_cfg`). A nightly that renames or changes one of those features breaks the build until the list there follows it.
nrf-ll needs the same nightly.

The crate follows the main branch of every dependency (the default branch, master, where a repository has none; nrf-ll
the branch its entry in [`Cargo.toml`](Cargo.toml) names), and
commits no `Cargo.lock`: a fresh checkout resolves the latest commits of the branches, and the local, ignored
`Cargo.lock` keeps them until `cargo update`. Its own dependencies name their git source and branch, not a version: with
only a version requirement Cargo can quietly fall back to an older crates.io release when a main branch drops a feature
that is asked for; a git source fails loudly instead. The `[patch.crates-io]` section
of [`Cargo.toml`](Cargo.toml) takes each crate from its branch, so that the crates the dependencies pull from crates.io
resolve to that same copy. Patches apply only to the workspace being built, so a
firmware repeats them in its own `Cargo.toml`. Two crates come from the revision Embassy's main branch names, as Cargo
cannot patch a Git dependency with another branch of the same repository: `nrf-pac` and `unitrait`.

## A device

Everything that makes a device what it is lives in the device's own crate, typically in one module of its firmware:

- **The attribute table**, built at compile time with the exported `nrf_ble::gatt!` macro from `host::gatt`'s
  `Value`s (constant bytes, zeros, a write sink, the table's hash, or a `ValueId` the application's `Handler` reads
  and writes). Each named `char` becomes a `Char` constant to notify; the macro checks the client characteristic
  configuration descriptors while it compiles.
- **The name and appearance**, as constants the table and the advertising both take, so they never disagree. A device
  that wants its name set at build time reads it with `option_env!` and checks its length in a `const` assertion: the
  scan response carries at most 29 octets of it.
- **The connection parameters** (`link::ParamRange`): the Peripheral Preferred Connection Parameters characteristic
  takes their bytes with `host::gatt::ppcp`, and the host's `engine::Config::new` the same constant for its L2CAP
  request. `ppcp` and `Config::new` stop the build of a `const` value or configuration whose range is outside the
  specification's (`ParamRange::is_valid`), which every central would reject.
- **The advertising**: what it advertises (`host::adv::Content::new`: name, appearance, services, optionally the
  TX power level with `Content::with_tx_power`, and further encoded AD structures for pairing mode, such as a
  Microsoft Swift Pair beacon, with `Content::with_extra`, which stops the build of a `const` content whose structures
  are malformed or repeat one the content writes) and on which schedules (`host::adv::Schedule::new` over its
  `host::adv::Phase`s, one for pairing and one for reconnecting), joined by `host::adv::Advertising::new` for each
  mode. With the feature `directed-advertising`, a reconnection schedule may start with
  `Phase::directed(adv::DIRECTED_MAX)`: high duty cycle directed advertising (`ADV_DIRECT_IND` every 3.75 ms, at most
  1.28 s) to the bonded central, then the undirected phases. The Linux kernel connects to directed advertising from a
  device of its accept list whether BlueZ set it to auto-connect or only allows it to connect (`check_pending_le_conn`
  in `net/bluetooth/hci_event.c`), which makes a reconnection about 30 to 50 ms faster than at 20 ms. It is opt-in, and
  not yet tried on hardware. With `Privacy = off` in BlueZ's `main.conf`, Linux sends no identity resolving key at
  pairing and scans from its identity address, which the advertising targets. Any other `Privacy` value (`device`,
  `network`, `on` and the rest) makes Linux send its key and scan and initiate from resolvable private addresses; the
  link layer then targets a new resolvable private address made with the central's key each time the phase starts
  and whenever our own private address is renewed during it (Core, Vol 6, Part B, 6.1 and 6.2.2). Only a central whose
  controller resolves addresses itself (LL privacy: Linux 6.14 or later with a controller that supports it and BlueZ's
  address resolution flag set for the device, or an older kernel with the experimental LL privacy feature) recognizes
  that target; the host cannot, as a controller that initiates a connection answers only directed advertising to its own
  address or one it resolves (Core, Vol 6, Part B, 4.4.4.1 and 6.4). A central without it connects to the undirected
  advertising after the directed phase, about 1.28 s later than without one. The host notes that in the bond
  (`Bond::directed_works`, bit 4 of its flags, reported with `ConnEvent::BondUpdated` to store) once the bonded central
  connected with its key right after an unanswered directed phase, its connection request answering the undirected
  advertising (the link layer reports which one it answered, `link::Info::directed`, so a late answer to the directed
  advertising does not count), and later reconnections skip that phase (`Mode::skips`); a new pairing directs again. The
  all-zero key that a central without one may send with its identity address counts as none, and its bond is stored. A
  bond keeps only an identity address (`pdu::IdentityAddress`): a central that pairs from a private address and sends no
  identity address gets no bond and no `ConnEvent::Bonded`, its link staying encrypted with the pairing's key, unless an
  earlier pairing on that link made the bond: that is the central's bond, whose identity the new key goes into. The link
  keeps that key, and whether its pairing was authenticated, until it ends, as Zephyr's `conn->le.keys` does: a key
  refresh on that link gets the key and keeps its security level. It is kept in no bond: without the central's identity
  the next link cannot be told to be the same central's, and a bond would take the place of one that can. In pairing
  mode a directed phase advertises undirected at 20 ms instead, for the same time (`Mode::directs`).
  With `extended-advertising` as well, which has no high duty cycle directed advertising, the directed phase is low duty
  cycle directed advertising instead: an `AUX_ADV_IND` with `TargetA` (the central's identity, or the resolvable private
  address made with its key, `RxAdd` set) every 20 ms plus the random advDelay, connectable only by that central (its
  identity, or an `InitA` that resolves to it with the bond's key), for the phase's time, at most 1.28 s. It is no
  faster than undirected advertising at 20 ms, so it only helps a central that connects to directed advertising sooner
  than to undirected; the target, the bond's bit and the skip are the same.

```rust
use embassy_time::Duration;
use nrf_ble::{
    host::{
        adv::{Advertising, BATTERY_SERVICE, Content, HID_SERVICE, Mode, Overflow, Phase, Schedule},
        engine::{Config, Unclaimed},
        gatt::{Value, ValueId, ppcp},
    },
    link::ParamRange,
};

/// The name: the Device Name characteristic and the advertised name.
pub const NAME: &[u8] = match option_env!("MY_DEVICE_NAME") {
    Some(name) => name.as_bytes(),
    None => b"My Remote",
};
const _: () = assert!(!NAME.is_empty() && NAME.len() <= 29, "the scan response carries the name complete");
/// Appearance: a keyboard.
pub const APPEARANCE: u16 = 0x03C1;
/// 15 ms, a latency of 30 events, 6 s.
pub const PARAMS: ParamRange = ParamRange::new(12, 12, 30, 600);
/// The battery level, read through the application's handler.
pub const BATTERY_LEVEL_VALUE: ValueId = ValueId::new(0);
const PPCP: [u8; 8] = ppcp(PARAMS);
/// The HID report descriptor: a keyboard with report ID 1.
const REPORT_MAP: &[u8] = &[0x05, 0x01, 0x09, 0x06 /* and the rest of it */];

nrf_ble::gatt! {
    /// The attribute table.
    pub const DB;
    service 0x1800 {
        char 0x2A00 [read] = Value::Const(NAME);
        char 0x2A01 [read] = Value::Const(&APPEARANCE.to_le_bytes());
        char 0x2A04 [read] = Value::Const(&PPCP);
    }
    service 0x1801 {
        char 0x2B2A [read] = Value::Hash;
    }
    service 0x180F {
        /// The battery level, which the application notifies.
        char BATTERY_LEVEL: 0x2A19 [read, notify] = Value::Dynamic(BATTERY_LEVEL_VALUE);
        ccc;
    }
    service 0x1812 {
        char 0x2A4A [read] = Value::Const(&[0x11, 0x01, 0x00, 0x03]);
        char 0x2A4B [read] = Value::Const(REPORT_MAP);
        char 0x2A4C [write_without_response] = Value::Sink;
        /// The keyboard input report, ID 1.
        char KEYBOARD: 0x2A4D [read, notify; encrypted] = Value::Zeros(8);
        ccc;
        desc 0x2908 [read] = Value::Const(&[1, 1]);
    }
}

/// 20 ms for 3 s, 50 ms for 12 s, 400 ms for 45 s.
const PHASES: [Phase; 3] = [
    Phase::new(32, Duration::from_secs(3)),
    Phase::new(80, Duration::from_secs(12)),
    Phase::new(640, Duration::from_secs(45)),
];
/// 60 s to pair; 20 s for the bonded central to encrypt.
const PAIRING: Schedule = Schedule::new(&PHASES, Duration::from_secs(60));
const RECONNECT: Schedule = Schedule::new(&PHASES, Duration::from_secs(20));
const CONTENT: Content<'static> = Content::new(NAME, APPEARANCE, &[HID_SERVICE, BATTERY_SERVICE]);
/// The host's configuration: ask for PARAMS, keep a link nobody waits for.
pub const CONFIG: Config = Config::new(Some(PARAMS), Unclaimed::Keep);

/// The advertising of `mode`.
pub fn advertising(mode: Mode<'_>) -> Result<Advertising<'_>, Overflow> {
    let schedule = if mode.pairable() { &PAIRING } else { &RECONNECT };
    Advertising::new(mode, schedule, &CONTENT)
}
```

The firmware then builds its host as `Host::new(Link::new(&SHARED), &DB, CONFIG)`, advertises with
`HOST.advertise(&advertising(mode)?, &identity)` and notifies with `conn.notify(KEYBOARD, &report)`; the module
documentation of `host` shows the whole wiring. The crate's own tests use such a device too, a remote with a keyboard,
consumer control and a mouse over HID, a battery and device information (`src/host/example.rs`, test builds only), and
`tests/device.rs` builds one from outside the crate.

## Checks

A firmware repository around this crate may build for thumbv6m-none-eabi by default, and Cargo applies its
`.cargo/config.toml` to the directories below it; this crate's own `.cargo/config.toml` sets the host as the default
target again, so `cargo test` runs on the PC.

```sh
cargo test                                         # host tests, also with --features data-length, event-timing,
                                                   # directed-advertising, param-requests,key-missing,passkey,
                                                   # extended-advertising (with and without directed-advertising),
                                                   # att-mtu, eatt, eatt-bearers-5
cargo test --no-default-features --features nrf52833  # host tests for the nRF52833, also with the
                                                      # features of the first line, and all of that
                                                      # again with coded-phy
cargo test --no-default-features --features nrf51  # host tests for the nRF51
cargo check --features coded-phy                   # stops: coded-phy needs the chip feature nrf52833
ALL=defmt,param-requests,key-missing,passkey,event-timing,directed-advertising,extended-advertising,att-mtu,eatt,\
eatt-bearers-2,eatt-bearers-3,eatt-bearers-4,eatt-bearers-5
cargo clippy --workspace --all-targets --no-default-features --features nrf52832,data-length,$ALL
cargo clippy --workspace --lib --bins --target thumbv7em-none-eabihf --no-default-features \
    --features nrf52832,data-length,$ALL
cargo clippy --workspace --all-targets --no-default-features --features nrf52833,data-length,$ALL
cargo clippy --workspace --lib --bins --target thumbv7em-none-eabihf --no-default-features \
    --features nrf52833,data-length,$ALL
cargo clippy --workspace --all-targets --no-default-features --features nrf52833,coded-phy,data-length,$ALL
cargo clippy --workspace --lib --bins --target thumbv7em-none-eabihf --no-default-features \
    --features nrf52833,coded-phy,data-length,$ALL
cargo clippy --workspace --all-targets --no-default-features --features nrf51,$ALL
cargo clippy --workspace --lib --bins --target thumbv6m-none-eabi --no-default-features --features nrf51,$ALL
                                                   # each also with the chip feature alone, with defmt, and on the
                                                   # nRF52 chips with each feature set of the first line, without
                                                   # and with defmt
cargo build --release --target thumbv7em-none-eabihf
cargo build --release --target thumbv7em-none-eabihf --no-default-features --features nrf52833
cargo build --release --target thumbv7em-none-eabihf --no-default-features --features nrf52833,coded-phy
cargo build --release --target thumbv6m-none-eabi --no-default-features --features nrf51
cargo fmt --check
cargo doc --no-deps                                # rustdoc lints are errors too
cargo doc --no-deps --no-default-features --features nrf52833
cargo doc --no-deps --no-default-features --features nrf52833,coded-phy,extended-advertising
```

The link layer's own tests and checks run in nrf-ll ([its `ci/check.sh`](https://github.com/kufuchs1/nrf-ll/blob/main/ci/check.sh)); the
host tests here build it with its feature `testing`, as a dev-dependency only, for the constructors and the
advertising seams they use.

Clippy runs on every crate of the workspace and every target, the tests included: what
`cargo clippy --workspace --all-targets --all-features` would check, which cannot run as such, as the chip features
exclude each other. For each chip it runs with every other feature (`data-length` only on the nRF52 chips; of the
bearer counts the highest takes effect) on the host for all targets, and on the chip's target for the libraries, as the
tests need `std`; then the same with the chip feature alone, with `defmt`, and on the nRF52 chips with each feature set
of the tests' first line, without and with `defmt`; and all of that for the nRF52833 again with `coded-phy`.

The tests hold to the same lints as the library. A test takes a value it needs out of an `Option` or a `Result` with
`assert_some!` or `assert_ok!` (`src/test_assert.rs`), which assert that it is there, and compares an `Option` or a
`Result` with `assert_eq!` where it checks one; slices are read with `get`.

Beside the tests of each rule, random and mutated input goes into every parser and state machine of the host that
takes it (nrf-ll does the same for the link layer): advertising PDUs, signalling commands, L2CAP
fragments, K-frames and whole PDUs on every CID into the host engine (`host/engine/tests/fuzz.rs`); requests on four
tables at every security level and ATT MTU (`host/att/tests/fuzz.rs`); and a pairing interrupted by random PDUs and
events from every stage (`host/smp/tests/fuzz.rs`). Nothing may panic, overflow or stop making progress. The inputs
come from a fixed xorshift generator (`src/test_rng.rs`) with fixed seeds, so every run is the same and a failure
repeats.

Every Clippy group, `restriction` included, is an error. [`Cargo.toml`](Cargo.toml) allows only lints that another lint
or the strict setup itself contradicts (`separated_literal_suffix` among them: a literal is written `150_u32`), the two
byte orders the code converts integers in (`little_endian_bytes`, `big_endian_bytes`; `host_endian_bytes` stays an
error), `missing_asserts_for_indexing`, which the expansions of defmt's derive and level macros trip (`indexing_slicing`
still refuses every slice index of the crate's own code), and `question_mark_used`, a choice of `?` over the early
returns written out. The code has no `#[allow]`; `#[expect]` marks the two exceptions it needs, each with its reason:
the re-export of the link layer (`pub_use`), and the matches over the link layer's non-exhaustive enums, whose
wildcard arm another crate cannot leave out (`wildcard_enum_match_arm`).

## License

MIT or Apache-2.0, at your option.
