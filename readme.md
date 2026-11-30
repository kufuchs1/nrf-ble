# nrf-ble

A Bluetooth LE link layer for the nRF52832, the nRF52833 and the nRF51, written in Rust on Embassy, together with a
minimal host for Linux and BlueZ in the same crate. The link layer drives the radio directly; the host serves one
central as a peripheral. Three firmwares use it from its main branch: those of the Logitech MX Master 3S mouse and the
MX Keys S keyboard on the nRF52832, and that of a presentation remote on an nRF51802. The nRF51 path runs on hardware
with BlueZ in the presentation remote (see [nRF51](#nrf51)), the nRF52832 path in the mouse: extended and directed
advertising on LE 2M, pairing, reconnection and EATT with BlueZ 5.88 on Linux 7.3. The nRF52833 builds and passes the
host tests, but nothing has run on one yet (see [nRF52833](#nrf52833)), and neither has its optional LE Coded (long
range, the feature `coded-phy`, see [LE Coded](#le-coded)). Where this readme says "the nRF52 chips", it
means the nRF52832 and the nRF52833, which share the link layer's code.

## Status

The host (`src/host`) talks to the link layer through the typed Rust API of [`src/link.rs`](src/link.rs), with no HCI
between them: no command or event is encoded into bytes. Its only target is Linux with BlueZ.

The crate is device-agnostic: it holds no device's attribute table, name, appearance, connection parameters or
advertising. Each firmware defines those itself with the crate's building blocks, as [A device](#a-device) shows.

What it holds:

- The link layer with its typed API and the peripheral latency hold (see below), each of its functions a typed call:
  identity, filter accept list, resolving list and privacy, advertising, long term key replies, disconnection,
  connection parameter requests and replies, data length, PHY, authenticated payload timeout, RSSI and the central's
  features and version.
- The host's AES seam (`host::Aes`, the hardware ECB behind `host::Ecb`, software AES in the tests).
- The cryptography of pairing: f4, f5 and f6 in `host::smp::toolbox`, over the AES-CMAC of the RustCrypto
  `cmac` crate, and P-256 key generation, Diffie-Hellman and public key checks in `host::smp::ecc`, from the RustCrypto
  `p256` crate behind the crate nrf-ble-p256 of this repository (`p256/`; see
  [Cryptography of pairing](#cryptography-of-pairing)).
- The security manager (`host::smp::Responder`): LE Secure Connections Just Works pairing as responder, with bonding and
  the identity keys both ways, as a state machine without input or output of its own. Once a pairing on a link bonded,
  a Just Works pairing on that link is refused with Authentication Requirements (0x03), as Zephyr's
  `update_keys_check` refuses to overwrite keys with an unauthenticated pairing: its key would differ from the bond the
  firmware stored, or refused to store, while the central kept it. Only Passkey Entry may replace the link's keys, a
  Just Works key included. A pairing on a link that is already encrypted ends with the key refresh to the pairing's
  key as a first pairing ends with the encryption; only an encryption with the pairing's own key ends it, so a refresh
  with the bond's key that the central started before our `DHKey` check leaves the pairing waiting until its 30 s
  timer ends the link, and gives no bond and no authenticated level. After a pairing that showed the central our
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

What has run on hardware: the nRF51 path, with BlueZ, in the presentation remote's firmware. The nRF52832 path (the
answer within the interframe space from two prepared slots, the next PDU prepared during the sleep, the latency hold
after traffic) and the optional features below have not.

### Discovery

The engine holds the peripheral latency off from the connection until discovery is over, then reports
`ConnEvent::Ready` and lets the latency go: Linux reconnects with the latency it stored, and every ATT round trip would
otherwise wait for it. BlueZ creates its input device only once it has the Write Response to the last input report
configuration write, and drops reports before it, so discovery counts as over:

- once the central acknowledged that Write Response and ATT has been idle for `INPUTS_IDLE` (100 ms) since;
- without such a write, once ATT has been idle for `READY_IDLE` (1 s) on the encrypted link;

A bonded reconnection takes the first path too: BlueZ gives each connection a new GATT client, whose first
notification registration of a characteristic writes its descriptor (`register_notify` in `shared/gatt-client.c`),
and HoG reads each input report's descriptor, then registers (`ccc_read_cb` in `shared/hog.c`: "Enable notifications
regardless, as the HID Device may not persist them"), so the bond's restored subscriptions never spare the write and
a shorter idle for them would gain nothing with BlueZ. The 1 s fallback is for a table without input reports or a
central that writes none of their descriptors.

### Service Changed

A table whose layout can change, as a firmware update may change it, declares the Service Changed characteristic
(0x2A05, indicate only, no value, open, with its client characteristic configuration) first in the GATT service, after
only services whose layout never changes, so its handles never move; `gatt::Db::new` refuses it anywhere else. The
host then keeps each bonded client's change-aware state (Core, Vol 3, Part G, 2.5.2.1) in its bond, as the first four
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

Each is off by default, so a device without it builds exactly as without the feature:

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
  refused with Authentication Requirements (0x03) when `require_mitm` is set. `ConnEvent::PasskeyRequested` asks for
  the six digits the central displays, which the firmware gives with `Conn::enter_passkey(Some(passkey))`, or
  `enter_passkey(None)` to refuse (Passkey Entry Failed, 0x01). The twenty rounds of commitments follow the Core
  specification, volume 3, part H, section 2.3.5.6.3: a wrong passkey fails with Confirm Value Failed (0x04) in the
  round of its first wrong bit. The Diffie-Hellman job runs while the user types. The 30 s timer runs while the user
  types, from our public key, the PDU queued last (the Core specification, volume 3, part H, section 3.4, restarts it
  only when a PDU is queued), so it bounds the pairing also on a link that is already encrypted. The bond of a Passkey
  Entry pairing is `authenticated`, and a link encrypted with it, or with that pairing's key, has
  `Sec::Authenticated`: the table may then hold attributes that need it (`authenticated` in `gatt!`), which
  `Host::new` refuses with a configuration that cannot pair with Passkey Entry. Keypress Notifications are never asked
  for; those of a central are ignored. It is tested against the reference central with known passkeys, end to end
  through the host, with every failure, the timer and the toolbox's sample data of f4, f5 and f6.
- **`directed-advertising`**: a reconnection schedule may start with `Phase::directed(adv::DIRECTED_MAX)`, high duty
  cycle directed advertising to the bonded central, to a resolvable private address made with its key if it sent one
  (see [A device](#a-device)), or with `extended-advertising` low duty cycle directed advertising every 20 ms. Each
  directed phase costs one AES block when it starts, and one more if our private address is renewed during it. That
  renewal, six random bytes and two AES blocks for our address and the target, runs in front of the next event, so
  in high duty cycle advertising that one event may follow the last one later than the 3.75 ms the specification sets
  (Core, Vol 6, Part B, 4.4.2.4.3), once per private address timeout.
- **`extended-advertising`**: Bluetooth 5 extended advertising in place of legacy advertising, for centrals that scan
  with the extended commands (Linux with a Bluetooth 5 adapter). An `ADV_EXT_IND` on each primary channel points to
  one `AUX_ADV_IND` on a secondary channel, which holds up to 245 octets of advertising data (239 when directed; 242
  and 236 on the nRF51, whose radio takes at most 254 octets of a packet from RAM) and no scan response:
  `Content::data` puts the TX power level and the complete name in the advertising data. The ADI's advertising data ID
  is random and changes, never to the value last sent, with every new data and every new private address, and so does
  the secondary channel sequence. A central connects with `AUX_CONNECT_REQ`, which the `AUX_CONNECT_RSP` answers
  within the interframe space; the connection's transmit window opens 2.5 ms after the request, on the secondary
  channel's PHY and channel selection algorithm 2. The secondary channel runs on LE 1M, or on the nRF52 chips on LE 2M
  with `Advertising::with_secondary_phy(Phy::M2)` (`AdvParams::secondary_phy` at the link API), half the airtime for a
  central that takes it; the nRF51 stays on LE 1M. Every packet starts at a time of TIMER0, so each `ADV_EXT_IND`'s
  `AuxPtr` names the same 30 us unit; a packet whose start is too close when the radio is armed is skipped and
  counted, and so is a request decided late: its answer in place only after the radio started sending it, or its check
  ended only after the answer did, when a refusal no longer stops it (342 us after the request on LE 1M, 250 us on LE
  2M; both counters in the log with `defmt`, with a timing sample every 1024th event); on the nRF51 the radio then
  stops, which cuts short a second answer its shortcut to send started after the first. The answer's `TargetA` is the
  request's `InitA` also for a central in device privacy mode that sends its identity address, against a
  recommendation of the specification, as initiators take no other. With the feature the link layer sets bit 12 (LE
  Extended Advertising) of its features. No legacy advertising is compiled in. With `directed-advertising`, a directed
  phase is low duty cycle directed advertising, an `AUX_ADV_IND` with the target at the phase's interval. Not yet
  tried on hardware.
- **`att-mtu`**: the ATT server answers an Exchange MTU Request with 65 instead of 23 (`att::ATT_MAX`), and the fixed
  channel's ATT MTU becomes the smaller of the client's and 65, at least 23, from the next request on. BlueZ offers
  517, so in its first discovery after pairing a Read or Read Blob Response carries up to 64 octets of a value, a Find
  Information Response up to 15 entries of 16-bit UUIDs and a Read By Type Response up to 9 characteristic declarations,
  each in up to three link layer fragments: a Report Map of 167 octets takes 3 reads instead of 8. A reconnection with
  a cached table reads little and gains little. Notifications stay within 20 octets and one fragment, and a dynamic
  value within 22 octets (`gatt::DYNAMIC_MAX`). The engine's response slot grows from 23 to 65 octets.
  `att::Server::handle` then takes a slot of `att::ATT_MAX` octets. Runs on the mouse: BlueZ's Exchange MTU of 517
  gets 65.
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
- **`event-timing`**: `Link::next_connection_event(epoch)` tells when the link layer listens next and until when a
  fragment queued then still goes out at that event (see [The typed link API](#the-typed-link-api)), for a firmware
  that takes its input just before an event, such as a mouse that reads its sensor in time for the report to ride
  the coming event. The link layer then plans each event in `link::Shared`.
- **`coded-phy`** (nRF52833 only; the build stops without the chip feature `nrf52833`): LE Coded, long range with
  S=8 and S=2, on links and with `extended-advertising` on the primary and secondary advertising channels. See
  [LE Coded](#le-coded). Not yet tried on hardware.

A firmware enables the features it needs: a mouse, for example, `param-requests` and `key-missing`, a keyboard also
`passkey`.

### Cost

Against a build without the feature (flash of a firmware's release build; static RAM). The nRF52833 builds the same
code as the nRF52832; its costs have not been measured separately.

| Feature | nRF52832 | nRF51 |
|---|---|---|
| `data-length` | +1.5 KB RAM | not available |
| `directed-advertising` | +1.2 KB flash, +24 B RAM | +1.3 KB flash, +24 B RAM |
| `extended-advertising` | +2.8 KB flash, +0.4 KB RAM | +2.5 KB flash, +0.4 KB RAM |
| `att-mtu` | +0.3 to 0.5 KB flash, +40 B RAM | +0.3 to 0.5 KB flash, +40 B RAM |
| `eatt` | +296 B RAM, about +150 B per further bearer (its channel, response slot and buffer of a split SDU) | the same |
| `event-timing` | +0.5 KB flash, +32 B RAM | +0.4 KB flash, +32 B RAM |

`coded-phy` exists on the nRF52833 alone; its flash has not been measured, and a `Connection` grows by the power
controls of LE Coded's two codings and a few bytes of state, 104 bytes in the 64-bit host build.

## The typed link API

`link::Shared` is the static the link layer task and the host share; `link::Link` is the host's copyable handle on it.

- **Epochs:** each link has an `Epoch`, which `Event::Connected` and `Link::info` carry. A call for a link that ended
  returns `Error::Gone` and has no effect on the next link.
- **Events:** `Link::next(&mut acl)` returns `Rx::Event` and `Rx::Acl`, which leaves the fragment in `acl`. The event
  queue holds 6 events of 12 bytes, as the thread executor stalls for about 3 s during a P-256 multiplication; the
  connection keeps 3 more until there is room.
  `Event::Connected` comes before the first received fragment of its link and `Event::Disconnected` after its last,
  and after every event the connection kept back for want of room, among them `Event::Encryption` and the
  `Event::ParamsUpdated` that ends a parameter request of the host's; events and fragments are not otherwise in one
  order.
- **Received data:** each `AclIn` carries an `encrypted` flag, set when the link layer received the PDU, so a security
  check does not depend on when the host learns of the encryption.
- **Sending:** `try_send` and `send` queue one fragment of up to 27 octets (251 with `data-length`), `tx_room` gives
  the free room, `tx_room_changed` waits until the link layer took a fragment or the central acknowledged some, and
  `in_flight` counts the fragments the central has not acknowledged, so the host can bound the fragments in flight
  (two, or three with `engine::Config::with_notify_depth`) and learn when the central received what it sent.
- **Connection event timing** (feature `event-timing`): `Link::next_connection_event(epoch)` gives a `NextEvent` in
  Embassy's time: `start`, when the radio starts listening at the next event the link layer means to listen at,
  `queue_by`, the latest time a fragment queued then still goes out at that event, and the `interval`, for a firmware
  that takes its input just before an event and queues its report in time instead of at a random point of the
  interval. The link layer plans each event before it sleeps towards it and stores the plan in a few words under the
  lock; the host converts it when it asks. `queue_by` is 331 µs before `start` on the nRF52 chips (TIMER0's restart,
  which may come an RTC tick early), and 331 µs plus the crystal's current lead on the nRF51 (see the host data before
  an event below). It is a best-effort bound: a crystal that comes up late, about one restart in fifty, can still
  leave the data for the next event. A firmware reaches it through `Host::port()`.
- **Link information:** `Link::info` gives the central's address on the air with its type, its resolved identity
  separately, our own address on the air (the resolvable private address or the identity), the parameters and the
  central's clock accuracy: pairing uses the addresses on the air.
- **Long term key:** `ltk_reply` takes the key least significant octet first, as the link layer uses it.
- **Link counters:** `Link::counters` gives the link layer's counters of the current link as of its last 10 s report, or
  of the last link with how it ended (`End`: supervision timeout, the central's or the host's termination, or an error
  of the link layer, with the code), until the next link starts or a reset: connection events, skipped and missed
  events, CRC errors, packets received, retransmissions, late crystal starts with the crystal's current lead, late radio
  starts (a receiver start, answer or turnaround armed only once its time had passed, each handled as that packet lost),
  and the largest anchor drift with the window widening it came with. The link layer copies them under the lock every
  10 s, at the first connection event it listens at once that time passed (an interval after that event if a long run of
  skipped events made it later), and when the link ends, from the counters of its statistics log, so a firmware can keep
  them without a log.

## What it does

- **Advertising:** legacy advertising on the LE 1M PHY: all five advertising types, scan responses, the advertising
  channel map and the filter accept list. Resolvable private addresses from the identity resolving key the host puts
  into the resolving list, renewed when they expire after 15 minutes, or the timeout the host sets, also while
  advertising keeps running, together with the target of directed advertising; peer addresses in the resolving list
  are resolved for the filter accept list and for directed advertising. Directed advertising from a private address
  targets a resolvable private address made with the peer's key, also without address resolution, as in Zephyr, and a
  central that answers from that target counts as the peer. A reset forgets every key the host gave.
- **Connections:** as peripheral, with channel selection algorithm 1 or 2, as the central chooses. It answers the LL
  control procedures a central starts. A host that called `Link::set_host_decides_params` decides on the parameters a central
  asks for (`Event::ParamsRequested`, `Link::reply_params`), and has them rejected if it does not answer in 30 s;
  otherwise the link layer accepts any valid parameters. Invalid ones, among them a preferred periodicity above the
  maximum interval, are rejected with Invalid LL Parameters (0x1E) before the host sees them, as in Zephyr's
  `cu_check_conn_parameters`. Our own procedures wait until the central's update arrives. A
  `Link::request_params` the host makes while it answers is part of that answer: it leaves an own request of the host
  alone and completes when the central's procedure ends, with the update or with the reason it ended. Every packet
  from the central gets an answer, also one with a CRC error, and sets the anchor; a control PDU of the wrong length
  is answered as unknown, except while encryption starts or pauses (see below), when it ends the link. So is an
  `LL_CONNECTION_PARAM_RSP` from the central, which only a peripheral sends, as in Zephyr. A central's `LL_PHY_REQ` is
  answered with `LL_PHY_RSP` and our preferences also when it names no PHY this side has, and its procedure takes the
  place of ours: the central's `LL_REJECT_EXT_IND` of our crossed `LL_PHY_REQ` ends only ours, so
  the host learns of the rejection while the central's procedure keeps its 40 s response timeout until its
  `LL_PHY_UPDATE_IND`, and an `LL_UNKNOWN_RSP` naming `LL_PHY_REQ` from that central answers nothing of ours. A central
  that answers a procedure of ours with `LL_UNKNOWN_RSP` ends it with Unsupported Remote Feature (0x1A), reported
  where the procedure reports, and is not asked for it again on the link: a later `Link::set_phy` or
  `Link::read_remote_features` completes at once with 0x1A, `Link::request_params` returns `Error::UnsupportedRemote`,
  and the data length is not offered again. Zephyr does the same for all but the feature exchange, which it asks for
  again; a central without it on the link refuses it again, so it is not asked here. LE Ping is asked again when it is due, as the unknown response is an
  authenticated packet too, and an unknown response to our `LL_VERSION_IND`, which every link layer has, ends the link
  with LMP PDU Not Allowed (0x24). As in Zephyr, a PDU of the reserved LLID 0b00 is acknowledged and dropped, and so
  is any PDU without payload, whatever its LLID: it carries no MIC on an encrypted link (Core, Vol 6, Part B, 2.4),
  uses no packet counter, and reaches neither the host nor the control procedures, in every encryption phase.
- **Link end:** a link whose central sends nothing in its first six connection intervals ends with Connection Failed to
  be Established (0x3E) once the sixth transmit window (event 5) passed unheard, as Zephyr counts them down; no window
  opens at the deadline itself. A window skipped as the crystal ran too late for it counts among the six, and the next
  one lies an interval later, as after a window missed. The supervision timeout runs from the central's first packet on,
  also where it is shorter than those six intervals (Core, Vol 6, Part B, 4.5.2), and starts again at the instant of a
  connection update, with the new timeout, as in Zephyr. The host reads every packet the link acknowledged before it
  gets `Event::Disconnected`; requests of the host for a link that ended cannot reach the next one, and every link
  starts with the default authenticated payload timeout.
- **RSSI:** `Link::rssi` gives the averaged signal strength of the central's packets. The sample of a packet whose
  answer was in place only after the radio started sending it is left out, as our own packet may have measured it.
- **Keys:** keys the host gave, and the keys of a link, are overwritten once they are no longer needed, where the
  crate keeps them: the long term key of `ltk_reply` once the link layer derived the session key from it, or when the
  link ends or on a reset if it never did; the session key, IVs and CCM state when the link ends; the identity
  resolving keys of the resolving list when the host removes them or on a reset, and the link layer task's copy of the
  list after each advertising event, before the sleep to the next one, and before a link runs. A copy the compiler
  makes on the stack is out of reach.
- **Encryption:** AES-CCM. A central can refresh the key of an encrypted link: encryption pauses and starts again with
  the new key without a disconnection. From the central's `LL_ENC_REQ` or `LL_PAUSE_ENC_REQ` until the procedure has
  finished, for a first start as for a refresh and also while the host looks up the key, the central may send only the
  procedure's next PDU, `LL_TERMINATE_IND`, or an `LL_REJECT_IND`, `LL_REJECT_EXT_IND` or `LL_UNKNOWN_RSP` that refuses
  a procedure of ours still running (Core, Vol 6, Part B, 5.1.3), which ends that procedure as at any other time, and
  nothing answers it: any other PDU, data or control, and one that names nothing of ours that runs, ends the link
  unanswered, with Connection Terminated due to MIC Failure (0x3D), as in Zephyr. A host without a key rejects a first
  start (`LL_REJECT_IND` with PIN or Key Missing, 0x06), and the link goes on unencrypted; after a pause the link layer
  ends the link with `LL_TERMINATE_IND` and 0x06 instead (5.1.3.1), sent plain as the paused central reads it, and the
  host learns of the end with that reason once the central acknowledges it or keeps the link alive until the
  termination's deadline, a supervision timeout after it was queued; the encryption procedure's own timeout no longer
  applies then. A central that falls silent before it acknowledges ends the link by supervision timeout (0x08). An
  encrypted link has to carry a packet with a valid MIC at least every 30 s, or as long as the host sets: after three
  quarters of that time without one, the link layer pings the central at the next connection event it listens to
  anyway, so the ping breaks no run of skipped events; at the latest when twice the longest run of events (the latency
  plus one) is left of the time, and at once for a time too short for that. It then
  listens at every event until the response arrives, and the host learns when the whole time passes. A central that
  leaves the ping unanswered for 40 s ends the link with an LL response timeout, as any other procedure does. A key
  reply for a link that ended before the host answered returns `Error::Gone` and has no effect on the next link.
- **Connection parameter requests from the host** run one at a time: `Link::request_params` returns
  `Error::Disallowed` until the previous one reported its `Event::ParamsUpdated`, and `Error::UnsupportedRemote` for a
  central without the connection parameters request procedure or one that answered it as unknown, for which the host
  sends the L2CAP request.
- **Data length extension** (feature `data-length`, nRF52 chips only): payloads of up to 251 octets each way instead of
  27. The link layer receives 251 octets from the start and tells a central that asks (LL_LENGTH_REQ). It sends longer
  packets once the host allows them for the link (`Link::set_data_length`) or for new links
  (`Link::set_suggested_length`), and then asks the central itself; a longer length only takes effect once the central
  was told and answered, or acknowledged our answer. The host learns the effective lengths from `Event::DataLength`. The
  host's fragments hold up to 251 octets and are sent in fragments as long as the central
  receives, within its time on the air. From an `LL_PHY_RSP` or `LL_PHY_REQ` of ours that offers other PHYs than the
  one this side sends on, or an `LL_PHY_UPDATE_IND` that names another for our side, until the instant, the PDUs this
  side prepares also fit the effective time on each of those that may take fewer octets (LE 1M from LE 2M, LE 1M and
  LE 2M from LE Coded, LE Coded from either), as one unacknowledged at the instant goes out again on the PHY the update
  names (Core, Vol 6, Part B, 4.5.10; Zephyr's `pu_select_phy_timing_restrict` likewise, with a single PHY). A control
  PDU longer than 27 octets, longer than any this side knows, is answered as one of the wrong length. The CCM runs in
  extended length mode and generates its key stream when it is armed, as in Zephyr, instead of at radio READY.
- **LE 2M PHY** (nRF52 chips only) when the central supports it, which halves the airtime of every packet: the link
  layer asks for it once the link is encrypted and answers the central's own request. A central whose features name
  neither LE 2M nor LE Coded (of those this side has) lacks the PHY update procedure (Core, Vol 6, Part B, 4.6): it is
  not asked, and `Link::set_phy` completes at once with Unsupported Remote Feature (0x1A), as in Zephyr's
  `ll_phy_req_send`; unknown features count as supported. The two directions may use different PHYs, as the central
  chooses in its update: the radio switches PHYs only while it is disabled, so the answer then starts from TIMER0 once
  the other PHY is set, and the event closes after it. At the update's instant the anchor, the central's access
  address event, moves by the 16 µs that event comes earlier after the packet's start on LE 2M than on LE 1M, so that
  the next window opens where the central's packet starts. With the feature `coded-phy` on the nRF52833, also LE
  Coded (see [LE Coded](#le-coded)).
- **Features and parameters:** once the link is encrypted it asks for the central's features; a connection parameter
  request from the host goes out with the connection parameters request procedure if the central supports it, on an
  encrypted link or not.
- **LE power control:** a central can ask for another transmit power, learns of the link layer's own changes and how far
  it could lower its own power. The transmit power also follows the link on its own: the radio measures the signal of
  every packet from the central and, taking the path as symmetric, lowers the power from 0 dBm in steps down to -40 dBm
  on the nRF52 chips (-20 dBm on the nRF51) while the central would still hear the device well, and raises it again, up
  to the ceiling (by way of +3 dBm on the nRF52832, and of +2 and +3 dBm on the nRF52833), when the signal weakens or
  the central does not acknowledge a packet that went out in time; after that it waits 64 packets before stepping down.
  On the nRF52 chips it steps down only to a level at which the central would still hear the device within the window,
  so the 20 dB between -40 and -20 dBm do not make it step back and forth. The ceiling is +4 dBm, the highest level of
  the nRF52832 and the nRF51, and a central's requests stop at it too. Only the nRF52833 has `Link::set_max_tx_power`,
  which sets another ceiling for the links that start afterwards, between 0 dBm and +8 dBm (see [nRF52833](#nrf52833));
  on the other chips the ceiling is fixed and costs nothing at run time.
  A power a central asked for is kept as a floor for 1024 received packets (about 8 s of traffic at 7.5 ms); then the
  link layer decides again and reports each change to a central that asked for reports. Some centrals ask for the
  maximum once and never again. A request with Delta 0 asks for no change (Core, Vol 6, Part B, 5.1.17): it is
  answered with the power in use and sets no floor. Advertising always uses 0 dBm.
- **Connection events with several packets:** the event goes on while the central or the link layer has more data
  (MD) and another exchange fits before the next event. Received payloads wait in plain text and are handled after
  the event, so the answer within the 150 µs interframe space stays short. A control PDU, a CRC error, a payload
  without room towards the host, a running encryption or termination procedure, different PHYs per direction, or LE
  Coded close the event after the answer.
- **The answer within the interframe space:** two transmit slots hold the PDU on the air until the central acknowledges
  it and the next one, which is copied, and on an encrypted link sealed by the CCM, before the event
  (`src/connection/transmit.rs`, `src/connection.rs`); preparing only peeks at the control queue and the host's packet,
  and a PDU uses up its packet counter only once it is sent. Right after the access address of the central's packet the
  radio points at the PDU on the air, so the answer only decides, switches to the prepared slot or writes an empty PDU
  there, and patches the header flags, which the MIC does not cover: no copy, no seal, no queue and no host call. An
  answer that comes too late resends our previous PDU with its previous flags, which the central takes as a
  retransmission, and never sends the received packet back; within the interframe space nothing writes to the buffer the
  radio points at but that header byte. The nRF52 chips prepare the next PDU while their answer goes out, so an event
  carries several PDUs of ours. Their CCM seals at 2 Mbit/s on every PHY, as Zephyr does, the key stream and 4 µs an
  octet, about 190 µs for 27 octets and 1.1 ms for 251: after a short answer of ours a seal can outlast the turnaround,
  the central's next packet is then missed, and the PDU goes out at the next event. The nRF51 prepares between events
  only and sends one new PDU per event until its timing is measured. Within an event the turnaround after a packet is
  armed once the one before it enabled the radio; one armed only after its packet had ended, by a CPU held up for about
  130 µs, would never enable the radio on the nRF52 chips, and on the nRF51, whose radio follows the shortcuts set at
  the END, the turnaround after our answer would come after the shortcut to send had ramped up a second packet. So the
  link layer checks the packet's END once it armed the turnaround: the turnaround after our answer then stops the radio
  and ends the event as without more data, and the one to answer the central's packet ends it as after a packet not
  heard, unanswered, which the central sends again.
- **Host data before an event:** the next PDU is prepared before the link layer sleeps towards an event, and the sleep
  wakes on the host's signal, so data the host queues meanwhile is prepared again and goes out at that event while at
  least 500 µs remain. The sleep listens for the host only until the crystal starts, 300 µs plus the crystal's lead
  before the radio. On the nRF52 chips, what the host queued since is prepared once TIMER0 runs again, 300 µs before the
  radio, while 200 µs remain (a plain preparation takes a few microseconds there, the radio's setup about as long):
  data queued until TIMER0's restart goes out at the coming event, a limit the crystal's lead, 0.3 to 1.5 ms, closer
  to it. On an encrypted link the seal takes longer, about 190 µs for 27 octets of payload and about 1.1 ms for 251
  at 2 Mbit/s; one that runs past the radio's start makes the start late, which counts as a missed event, and the PDU
  goes out at the next.
  The same holds where TIMER0 kept running because the event follows the last one within 3 ms: the sleep then waits
  on a timer and the host's signal until 300 µs before the radio, and a wake too late for the 500 µs rule is prepared
  at that point instead of waiting a whole interval.
  The nRF51 prepares nothing after the restart, so the 500 µs rule is its limit: its 300 µs after the restart also
  take a late crystal and the radio's setup on the 16 MHz Cortex-M0, and a preparation takes up to 68 µs there; the
  10 s report's `setup max` measures the first two.
- **Peripheral latency:** used while nothing is waiting to be sent and no connection or PHY update waits for its
  instant; data from the host ends the skipping at the next connection event. It is also held off, so that every
  connection event is listened to: during the first second of a link, for 200 ms or 8 connection events, whichever is
  longer, after any PDU with a payload in either direction other than LE Ping's, and while the host asks for it with
  `Link::hold_latency`. LE Ping is followed by nothing but its response, so on a resting link our ping costs one
  listened event besides the one it rides on (the response), and the central's two (our response, and its
  acknowledgement, which the link layer waits for as for any PDU of ours), not 200 ms of them (about 14 events at
  15 ms, 28 at 7.5 ms, every 22.5 s).
  Linux reconnects with the latency it stored from the very first event, so without the hold each ATT round trip of a
  reconnection could wait up to the whole latency. After an event in which it heard nothing from the central (no
  packet with a valid CRC), the link layer listens at every following event until it hears it again, and the latency
  resumes after that event, as Zephyr's peripheral does: a lost anchor is found again one interval later rather than
  after the whole latency, so a supervision timeout of a few latencies holds, such as 1 s at 15 ms and a latency of
  30 across a fade of half a second. The receive window widens with the time since the last anchor, up to half the
  interval less the interframe space. A run of skipped events is one sleep, which with the longest latency the
  specification allows lasts almost half the supervision timeout, up to 16 s: the radio's progress deadline
  (`health::checkpoint`, 10 s around each event) is armed before it for the planned sleep and 10 s more, so that
  `health::healthy` stays true while the link sleeps as planned, and a sleep that does not end still turns it false.

## Crypto for the host

The host can take its random numbers from the hardware generator ([`rng::fill`](src/rng.rs)) and AES-128 from the
hardware AES ([`crypto::encrypt_block`](src/crypto.rs), the ECB). The resolvable private addresses and the identity
resolving keys use the ECB as well. It shares its AES core with the link encryption, which aborts it during a radio
event: each block runs with interrupts off and is retried after an abort, once the link layer has handled the event.
The CPU sleeps until the ECB ends, woken by its pending interrupt; keep the `ECB` interrupt disabled in the NVIC.

### Cryptography of pairing

No cryptographic algorithm of pairing is our own: P-256 is the RustCrypto `p256` crate, AES-CMAC the RustCrypto `cmac`
crate, AES the hardware ECB (the `aes` crate in the host tests). What stays ours is what the Core specification
writes on top of them, and the drivers: the formulas of f4, f5, f6 and of ah, the address hash of resolvable private
addresses in [`crypto`](src/crypto.rs) (which key, which message, which octets of the result; volume 3, part H,
section 2.2), the byte order of the PDUs, the protocol checks of the central's key,
and the ECB, CCM and RNG drivers ([`crypto`](src/crypto.rs), [`rng`](src/rng.rs)).

P-256 (`host::smp::ecc`, `p256` with `arithmetic` and `ecdh`, without `precomputed-tables`, through nrf-ble-p256):

- nrf-ble-p256 ([`p256/`](p256/readme.md)), a crate of this repository and a path dependency of nrf-ble, is the only
  crate that uses `p256`. Its API is not generic (byte arrays and two opaque key types, no type parameters, no
  closures, no type of `p256` in a signature) and its four entry points are `#[inline(never)]`, so the generic point
  arithmetic of `primeorder` and `elliptic-curve` that `p256` reaches its multiplication through is compiled in that
  crate, not in nrf-ble: a firmware sets its opt-level with a profile override of nrf-ble-p256 (below), and nrf-ble,
  link layer included, keeps the firmware's. nrf-ble keeps the protocol around it: the checks of the debug key and our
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

## Power

On the nRF52 chips the radio uses the fast ramp-up of 40 µs instead of 140 µs, which shortens every receive window and
turnaround by 100 µs. The radio's own interframe timing works only with the slow ramp-up, so TIMER1 times the 150 µs
between two packets as in Zephyr's software switch: PPI channel 4 starts it at the end of a packet, and its compare
enables the radio through PPI channel 5, once for each turnaround the link layer arms: channel group 4 holds channel 5
alone and its compare disables it, as Zephyr's switch disables its group, so the end of the packet a turnaround started
never enables the radio a second time. Pass `TIMER1` to `Radio::new` and keep the `TIMER1` interrupt disabled in the
NVIC. The link layer uses the programmable PPI channels 0, 1, 3, 4 and 5 (and 18 with `coded-phy`), the fixed channels
20, 21, 25, 26 and 27 and the channel groups 0, 1 and 4; leave them to it. `nrf_ble::PPI_CHANNELS` and
`nrf_ble::PPI_GROUPS` hold them as bit masks for the chip built for, so a firmware that uses PPI checks its own
channels and groups against them in a const assert. TIMER0 and TIMER1 are shut down, not only stopped, between uses,
which avoids the standby current of anomaly 78 of the nRF52832 and the nRF52833. The nRF51 differs: see
[nRF51](#nrf51).

The link layer also takes Embassy's tokens of its PPI channels and groups, so no Embassy driver can have them:
`clock::Ppi` for `Clock::new` (channels 0, 1, 20, 21, 26 and 27 and group 1), `clock::CalibrationPpi` for
`clock::calibrate_rc` (channel 3 and group 0) and `radio::Ppi` for `Radio::new` (channels 4, 5 and 25 and group 4,
and 18 with the feature `coded-phy`, see [LE Coded](#le-coded)). `Radio::new`
takes the `RNG` too, which `rng` drives for the link layer and the host:

```rust
use nrf_ble::{clock::{self, Clock}, radio::{self, Radio}};
let radio_ppi = radio::Ppi::new(p.PPI_CH4, p.PPI_CH5, p.PPI_GROUP4, p.PPI_CH25);
let radio = Radio::new(p.RADIO, p.TIMER1, radio_ppi, p.RNG);
let clock_ppi = clock::Ppi::new(p.PPI_CH0, p.PPI_CH1, p.PPI_CH20, p.PPI_CH21, p.PPI_CH26, p.PPI_CH27, p.PPI_GROUP1);
let clock = Clock::new(p.TIMER0, p.RTC0, clock_ppi);
let calibration = clock::calibrate_rc(p.TEMP, clock::CalibrationPpi::new(p.PPI_CH3, p.PPI_GROUP0));
```

The high frequency crystal and TIMER0 run only around radio events and RC calibrations. Between events RTC0 keeps the
time and restarts TIMER0 at an exact tick before the next event. The time keeps the fractions of a microsecond that the
handovers cut, in 1/512 µs: the exact fraction of each restart's tick, and at each stop the mean half microsecond that
TIMER0's whole-microsecond reading cuts, so pauses do not make the time fall behind. During radio events the CPU sleeps
with `WFE` inside the link layer interrupt and wakes only on the radio events and, for the end of a receive window, a
TIMER0 compare, instead of polling them. Their interrupts stay disabled in the NVIC and only mark themselves pending, so
keep the `RADIO` and `TIMER0` interrupts disabled there. Only the short waits for an RTC compare a few ticks ahead also
wake on the RTC tick (30.5 µs).

The crystal starts 800 µs before TIMER0 at first. That lead then follows the crystal: 2 µs shorter after each restart
whose crystal already ran 100 µs before it, 100 µs longer after one whose crystal was late, within 300 to 1500 µs, so
about 2 % of restarts find it late. On the nRF51 it starts at 1500 µs and may grow to 2500 µs. A late crystal costs no
event: TIMER0 starts 300 µs before the radio. The 10 s connection report shows the lead.

The random delay of each advertising event and the entropy of each encryption start come from the RNG interrupt while
other tasks run: bind and enable `RNG` to `rng::on_interrupt`.

The RC oscillator is calibrated when the temperature changed by 0.5 °C, at the latest every 8 s: PPI starts the
calibration once the crystal runs and the clock interrupt reports the end, so the CPU wakes twice instead of polling.
The link layer counts on 500 ppm for its own sleep clock. Following the nRF52832 errata, the calibration runs with the
anomaly 192 workaround set (on the nRF52832 alone), the channel starting it disables itself after the first crystal
start event, which may come twice (anomaly 201), and the crystal counts as running once it reported its start, without
reading `HFCLKSTAT`. The channel capturing the timer at an RTC tick disables itself after the first compare event too,
which may also come twice (anomaly 179). `clock::calibrate_rc` takes the `TEMP` peripheral and its
`clock::CalibrationPpi`, and is driven by interrupts only: bind and enable `TEMP` to `clock::on_temperature_interrupt`
and `CLOCK_POWER` to `clock::on_clock_interrupt`, or it waits forever for its first temperature. A calibration whose
crystal or end does not come within 100 ms is retried at the next interval.
Dropping the calibration future releases the crystal. A firmware whose radio idles for long (a light sleep without
advertising or a link) calls `clock::pause_calibration`: the task finishes a calibration under way, then measures no
temperature and starts no crystal, so the crystal stays off; `clock::resume_calibration` before advertising again
measures and calibrates at once, whatever the temperature, as the RC oscillator may have drifted meanwhile. The crystal is shared through a reference count that changes with
its start and stop task in one critical section, and a connection event that finds the crystal stopped starts it again
before it listens.

Run the link layer in an interrupt executor above every other task, so nothing can delay its answer within the 150 µs
interframe space.

## nRF52833

Build with `default-features = false, features = ["nrf52833"]`; without `default-features = false` the build stops in
nrf-pac's build script, as for the nRF51. The nRF52833 is a 64 MHz Cortex-M4F like the nRF52832, with 512 KB of flash
and 128 KB of RAM, and its radio has all of the nRF52832's. The link layer runs the same code on both chips
([`src/chip/nrf52.rs`](src/chip/nrf52.rs)): the same peripherals, PPI channels, groups and Embassy tokens, LE 1M and
LE 2M, the fast ramp-up and the TIMER1 turnarounds, as described above. What differs is in
[`src/chip/nrf52833.rs`](src/chip/nrf52833.rs):

- **Nothing has run on an nRF52833.** The crate builds for it and passes its host tests; its radio, clock and CCM code
  has not been tried on the chip. The 10 s report's late answers, crystal lead and setup time are the counters to
  watch on the first links.
- **Errata:** the workarounds of nRF52832 anomalies 182 and 192, which write registers that the nRF52833 does not
  document, do not run. Of the nRF52833's errata on the link layer's peripherals, 78 (TIMER) is handled as on the
  nRF52832, 36 (CLOCK) and 66 (TEMP) are covered, and 225, the RSSI's dependence on the temperature by up to 3 dB
  (4 dB above 85 °C), is not corrected. The chip module names the sources (nrfx's errata table, Nordic's errata
  document of Revision 2, Nordic's and Zephyr's code) and goes through every erratum with an nRF52833 branch in nrfx:
  none concerns receiving or sending on LE 1M or LE 2M, nor the turnaround between them. 243 and 279 concern LE Coded,
  whose workarounds are still to be checked for the feature `coded-phy`.
- **Turnaround timing:** from Zephyr's `radio_nrf52833.h`: 40.9 µs from TXEN to the first bit on air on LE 1M and
  40.0 µs on LE 2M, and a receive chain of 9.4 µs on LE 1M and 5.0 µs on LE 2M. Against the nRF52832 only the answer on
  LE 1M to a packet received on LE 2M moves, 104 µs after the END event instead of 103 µs, and an extended advertising
  event takes 1 µs less. The values are Zephyr's, not measured with this crate.
- **Receiver ready time on LE 2M:** the product specification gives the fast ramp-up's 40 µs on LE 1M alone and no
  ready time on LE 2M. An MX Master 4 never received an `AUX_CONNECT_REQ` on LE 2M with the nRF52832's 40 µs, the
  reception after a turnaround timed to leave the receiver about 9 µs before the packet, while every reception on LE
  1M worked. The timing allows 100 µs on LE 2M instead: a turnaround to receive on LE 2M enables the receiver 41 µs
  after the END event of our packet instead of 101 µs, and a connection's receive window on LE 2M opens 60 µs earlier.
  It is an allowance, not a measurement; the advertiser's and the connection's logs measure the READY time.
- **Crystal:** the high frequency crystal is debounced for 1024 µs instead of the reset value's 256 µs, which the
  product specification recommends for crystals of 1.6 × 1.2 mm and smaller and which is right for every size; the
  crystal's lead follows the later start event.
- **Transmit power:** the levels are the radio's, -40 dBm and -20 to +8 dBm; the deprecated -30 dBm setting, which the
  chip sends at -40 dBm, is left out. The power stays at or below +4 dBm, as on the nRF52832, until the firmware raises
  the ceiling with `link.set_max_tx_power(8)`, a method only the nRF52833 build has. Above +4 dBm the radio needs
  supply headroom on the board, and the product's regulatory approval must cover the power, so each firmware chooses
  its ceiling.
- **Registers:** TIFS has ten bits. The CCM's `MAXPACKETSIZE` and `HEADERMASK`, which the nRF52832 lacks, keep their
  reset values, as do the radio's fields for direction finding and IEEE 802.15.4, and without the feature `coded-phy`
  the CCM's `RATEOVERRIDE` and the radio's fields for LE Coded.
- **Not supported:** direction finding with a constant tone extension and IEEE 802.15.4, which the nRF52833's radio
  has: the link layer neither claims nor uses them. LE Coded comes with the feature `coded-phy`.

### LE Coded

Build with `default-features = false, features = ["nrf52833", "coded-phy"]`; `coded-phy` without `nrf52833` stops the
build. LE Coded sends every packet's preamble, access address, coding indicator and TERM1 with S=8, 376 µs, and the
header, payload, CRC and TERM2 with S=8 at 125 kbit/s or with S=2 at 500 kbit/s: an empty PDU takes 720 µs with S=8
and 462 µs with S=2, 27 octets with a MIC 2704 and 958 µs, against 80 and 328 µs on LE 1M. The receiver decodes either
coding, by the coding indicator of each packet. **Nothing of it has run on hardware**: every time below is Zephyr's or
the specification's, not measured with this crate.

- **Links:** the link layer sets feature bit 11, answers a central's `LL_PHY_REQ` that names LE Coded alone with its
  preferences, takes LE Coded each way in `LL_PHY_UPDATE_IND`, and asks for it when the host does
  (`Link::set_phy` and `Link::set_default_phy` take bit 2). Events and `Link::phy` report LE Coded as 3, HCI's value.
  A link receives LE Coded in the radio's mode of S=8 and sends with its own coding, which the procedure leaves to each
  side: `Link::set_coding(Coding::S8)`, the default, or `Coding::S2`, for the links that start afterwards. A link that
  extended advertising on LE Coded starts sends with the advertising's coding, and prefers LE Coded alone both ways
  until the host calls `Link::set_default_phy`: a central that names every PHY in its `LL_PHY_REQ` would otherwise
  move it to LE 2M, which a link at long range is likely to lose.
- **Timing:** from Zephyr's `radio_nrf52833.h` (commit 02f236e1): 42.3 µs from TXEN to the first bit on LE Coded, a
  receive chain of 29.6 µs with S=8 and 24.6 µs with S=2 (the header's comment says 19.6), the receiver ready after
  40.3 µs as on LE 1M; the access address event 376 µs after the packet's start (Zephyr's `addr_us_get`). The anchor
  moves by the difference of the access address events when the receive PHY changes, 336 µs between LE Coded and LE 1M,
  and the listen for the central's first packet of an event lasts 21 µs longer after its latest access address than on
  LE 1M, for the longer receive chain (Zephyr's `lll_peripheral.c` adds the receive chain to that timeout). The answer
  within the interframe space is started by TIMER0, 78 µs after the END of a packet sent with S=8 and 83 µs after one
  with S=2, once the radio's RATEBOOST event told the coding, as for different PHYs per direction; a connection event on
  LE Coded carries one exchange. Zephyr's software switch instead arms a second compare for S=2 and cancels the first on
  RATEBOOST, which takes more PPI channels and groups; this crate leaves that out. The end of a packet is the radio's
  END event, as in Zephyr's HAL on this chip without direction finding, which calls PHYEND without a constant tone
  extension "generated in the same instant as EVENTS_END"; PHYEND is not used.
- **Encryption:** the CCM decrypts at 125 kbit/s and PPI channel 18 routes the radio's RATEBOOST to the CCM's
  RATEOVERRIDE task, with `RATEOVERRIDE` at 500 kbit/s, as Zephyr does with its channel 14; the PDUs sealed ahead of
  their event are encrypted at 2 Mbit/s. `radio::Ppi::new` takes `PPI_CH18` as its fifth token, and
  `nrf_ble::PPI_CHANNELS` holds channel 18.
- **Data length:** on LE Coded each direction's effective time is at least 2704 µs, 27 octets with a MIC with S=8 (Core,
  Vol 6, Part B, 4.5.10); a link that starts on LE Coded starts with these times and reports no `Event::DataLength` for
  them, as Zephyr's `ull_dle_init`. The link layer announces the time of its longest reception with S=8, and with
  `data-length` `link::LENGTH_MAX` allows 17040 µs, 251 octets with S=8. On LE 1M and LE 2M the effective time has only
  the least of 328 µs, as in 4.5.10 and in Zephyr: with a central that announces 17040 µs it is 17040 µs, more than the
  2120 µs that 251 octets take there, and the octets bound the packets. From an `LL_PHY_RSP` or `LL_PHY_REQ` of ours
  that offers LE Coded to a central that receives it, or an `LL_PHY_UPDATE_IND` that names it for our side, until the
  instant, the PDUs this side prepares also fit its effective time on LE Coded with this side's coding, at the least
  time 27 octets with a MIC with S=8 and 136 with S=2, as one unacknowledged at the instant goes out again there (Zephyr
  restricts the time likewise in `pu_select_phy_timing_restrict`). With S=2 LE Coded's least time takes more than LE 1M
  in an effective time below about 1200 µs, so a procedure that offers both holds the PDUs to each. A PDU already on the
  air when the procedure starts keeps its length; one that is still unacknowledged at the instant can then outlast the
  effective time there.
- **Power control:** one control per PHY of the power control procedures, LE Coded with S=8 and with S=2 being PHYs 3
  and 4. Its targets are those of LE 1M; LE Coded's better sensitivity is not taken into account.
- **Extended advertising** (with `extended-advertising`): `AdvParams::primary_phy` and `Advertising::with_primary_phy`
  put the `ADV_EXT_IND`s on LE Coded, `secondary_phy` and `with_secondary_phy` the `AUX_ADV_IND`, the
  `AUX_CONNECT_RSP` and the link's start. On LE Coded the primaries are 1290 µs apart with S=8 and 690 µs with S=2,
  and the `AUX_ADV_IND` follows the last after 1482 and 912 µs, 12 µs into a unit of 30 µs from every `AuxPtr` as on
  LE 1M. The `AUX_CONNECT_RSP` is armed on TIMER0 once the request ended, by its coding, and a request whose answer
  cannot be armed in time is refused and counted as a late decision. The link's transmit window opens 3.75 ms after
  the request (Zephyr's `WIN_DELAY_CODED`). An event on LE Coded may outlast 20 ms, 26 ms with S=8 on both channels
  and 245 octets of data: `Link::advertise` raises the interval to the event's length, rounded up to a whole multiple
  of 0.625 ms (26.25 ms there). On an LE Coded secondary channel the event counts the `AUX_CONNECT_REQ` with S=8, as
  its coding is the central's choice.

What has to be measured on an nRF52833 before a firmware relies on LE Coded, with a sniffer that decodes LE Coded and
a central that supports it (BlueZ with a Bluetooth 5 controller that has LE Coded):

- the interframe space of our answers to packets sent with S=8 and with S=2, 150 ± 2 µs, which tests the ready time,
  both receive chains (S=2's 24.6 or 19.6 µs) and the END event's place relative to TERM2;
- the access address event's time after a coded packet's start, 376 µs, against the anchor and the receive windows;
- the CPU's time from END until TIMER0 is armed, within 78 µs (a late answer is not sent and counted as `unsent`, and
  the central sends its packet again), in the 10 s report's answer times;
- decryption of packets sent with S=2 (RATEBOOST to RATEOVERRIDE) and with S=8, without MIC failures, and the
  seal at 2 Mbit/s;
- reception of S=8 packets in the mode of S=2 (the advertiser's listen), and the `AUX_CONNECT_RSP`'s timing and the
  late decision counter;
- the window widening and the crystal over events that last milliseconds, the sensitivity and range gained, the
  current of an event at up to eight times the airtime, and the power control's targets on LE Coded;
- whether one of the nRF52833 errata whose subject is still open touches LE Coded.

## nRF51

Build with `default-features = false, features = ["nrf51"]`. Without `default-features = false` the build stops in
nrf-pac's build script with "Multiple nrfxx Cargo features enabled", as both chips are then enabled. The nRF51 is a
16 MHz Cortex-M0 with 16 or 32 KB of RAM, and its radio lacks parts of the nRF52832's:

- **Not available:** LE 2M (the link layer neither claims nor asks for it, answers a central's PHY request as unknown,
  refuses a `Link::set_phy` or `Link::set_default_phy` that names LE 2M or LE Coded with `Error::Unsupported`, and
  completes a `Link::set_phy` for LE 1M at once), the data length extension (the CCM encrypts 27 octets at most;
  `data-length` does not build for the nRF51), the fast ramp-up, and -40 dBm and +3 dBm: the power steps through -20,
  -16, -12, -8, -4, 0 and +4 dBm.
- **Turnarounds:** the radio's own interframe timing, with the shortcuts from the end of a packet over the disabled
  state to the next TXEN or RXEN, as Nordic's nRF51 SoftDevices and Zephyr do. `Radio::new` takes only `RADIO` and
  `RNG`; TIMER1, TIMER2 and the PPI channels 4 and 5 stay free. The link layer uses the programmable PPI channels 0, 1
  and 3, and 9 and 11 in place of the FORK registers the nRF51 lacks, beside the same fixed channels as on the
  nRF52832, and the channel groups 0 and 1; `nrf_ble::PPI_CHANNELS` includes 9 and 11, and group 4 stays free. `clock::Ppi::new` takes the channels 0, 1 and 9 and group
  1, `clock::CalibrationPpi::new` channels 3 and 11 and group 0. Embassy has no tokens for the nRF51's fixed channels,
  so only `nrf_ble::PPI_CHANNELS` covers them.
- **Ramp-up:** about 140 µs. Each receive window opens about 100 µs earlier than on the nRF52832, which costs a little
  more receive current per connection event.
- **Radio trim:** after powering the radio the link layer copies its BLE 1 Mbit trim values from FICR when FICR asks
  for it.
- **Clocks:** the firmware tells the link layer which crystals the board has, with `Clock::with_config`, before
  anything else starts the high frequency crystal: keep Embassy's `hfclk_source` internal. `Clock::new` takes the
  defaults, a 16 MHz crystal and the RC oscillator. `calibrate_rc` waits until either has run, so it may be spawned
  before the clock is created: it starts the crystal only once its frequency is set.

  ```rust
  use nrf_ble::clock::{self, Clock, HighFrequency, LowFrequency};
  let config = clock::Config::new()
      .high_frequency(HighFrequency::Mhz32)
      .low_frequency(LowFrequency::Crystal { ppm: 50 });
  let ppi = clock::Ppi::new(p.PPI_CH0, p.PPI_CH1, p.PPI_CH9, p.PPI_GROUP1);
  let clock = Clock::with_config(p.TIMER0, p.RTC0, ppi, config);
  ```

  The crystal frequency goes to `CLOCK.XTALFREQ`, whose reset value comes from `UICR.XTALFREQ`. With the RC oscillator
  `calibrate_rc` runs as on the nRF52832 and the link layer counts on 500 ppm; with a 32.768 kHz crystal, which the
  firmware starts through Embassy's `lfclk_source`, it counts on the accuracy given, and `calibrate_rc` waits forever
  without calibrating.
- **Interrupts:** bind the link layer's interrupt executor to `SWI0` (there is no `EGU0_SWI0`). The Cortex-M0 has two
  priority bits, but Embassy builds the nRF51 with three, so `P0` and `P1`, `P2` and `P3`, `P4` and `P5`, and `P6` and
  `P7` are the same level: the link layer must be in a higher pair than everything else, such as `P2` over `P4` or `P1`
  over `P2`, not `P2` over `P3`.
- **RAM:** without the data length extension a `Connection` takes 1248 bytes, `link::Shared` 840 (872 with
  `event-timing`) and the link layer task's future 2120 on thumbv6m, with
  packet buffers of 40 bytes and two transmit slots of 76.
- **Errata:** the nRF52832 workarounds are not applied. Of the nRF51's, only the sign of the temperature is fixed;
  the others wait for the nRF51802 errata document (see `src/chip/nrf51.rs`).
- **Timing:** the radio latches the answer's packet pointer about 140 µs after the END of the central's packet, some
  2,240 cycles of the 16 MHz CPU, and sends the buffer as it then holds it: an answer later than that resends our
  previous PDU with its previous flags (see [What it does](#what-it-does)). The answer takes about 400 to 600 cycles
  from the start of `Connection::respond` to the packet pointer, and about 100 more from the wake-up at the END
  (emulated on an nRF51 firmware's release build). The 10 s report and the end of each link log its counters: `R retx (A
  with ack), K acked (D data), L late (La on ack), U unsent, T late starts, answer max X us (ack Y us), F fallback,
  prepare max P us, setup max S us`, where `late` counts answers in place only after the radio started sending, `unsent`
  the answers not sent as their start had passed once armed, so that the central sends its packet again: on the nRF52
  chips those with different PHYs per direction whose start from TIMER0 had passed once they were in place, and on every
  chip those to a packet within an event whose turnaround was armed only once that packet had ended, `late starts` those
  and every other radio start armed only once its time had passed: an event's receiver start, which misses the event,
  and the turnaround after our answer armed only once that answer had ended, which ends the event, `answer max` the time
  from the END until the answer was in place, `retx with ack` the central's retransmissions that acknowledged ours,
  which also follow late answers without an acknowledgement (`late` less `on ack`), as those sent our PDU with its
  previous flags, so that only a count beyond those points to an answer the central did not take, such as an echo of its
  packet, `prepare max` the time preparing and sealing the next PDU takes between events, and `setup max` the time from
  TIMER0's restart, 300 µs before the radio's start, until that start is programmed: a late crystal and the radio's
  setup. The first eight events of a link log both headers of their first exchange, every control PDU of ours logs when
  it is sent and acknowledged, and the radio's packet layout is logged once per link.
  On the nRF51 the answer sets the turnaround after it at once, as the radio's own turnaround follows the END of our
  answer, about 230 µs after the central's for an empty PDU, also when the answer is late.
  The advertiser points the radio at the scan response once a request's access address came and stops at once for
  anything but a scan request, so a late scan request decision sends the scan response, never the request; such late
  decisions are logged. A scan response armed only once the request ended, or the radio's end armed only once the scan
  response ended, stops the radio, which cuts short a second scan response the shortcut to send started at that END;
  such late turnarounds are logged too. The ramp-up time is still to be confirmed against the nRF51802 product
  specification. The power control's 12 dB between stepping down and up assumes the nRF52832's RSSI accuracy; the
  nRF51's is coarser and may make the power step back and forth (see `src/power_control.rs`).

Embassy assumes 128 KB of flash on the nRF51, so its `Nvmc` cannot write the upper half of an nRF51802's 256 KB.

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
its `DEFMT_LOG`.

The radio's logs tell a receiver that is not ready in time from losses on the air and from a peer that sent nothing:

- **Boot:** `Radio::new` logs `nrf-ble <commit>: part, variant, package`, the commit of this crate the firmware was
  built with (`git describe --always --dirty` in the crate's directory, through a local path or Cargo's checkout of the
  git dependency; `unknown` without git) and the chip from FICR, and on the nRF52833 `HFXODEBOUNCE` and the register
  of the firmware's workaround for anomaly 246 (2 once it ran).

- **Extended advertising:** after a request's access address, or every 128 listens, `aux 2M: L listens, A address,
  C crc errors, P not a request (header), R refused (V with valid parameters), D late, T timeouts, N not ready; ready
  min..max us, address min..max us after the end, rssi heard, at timeout, state`. Each listen for an
  `AUX_CONNECT_REQ` after the `AUX_ADV_IND` polls the receiver's READY, timed from the END of the `AUX_ADV_IND`, and
  at a timeout samples the signal strength on the channel. No access address with READY later than about 150 µs
  points to the receiver; READY in time with only noise at the timeout to a central that sent nothing; an address with
  a CRC error, another header or a refusal to a request that came and was dropped.
- **Connection:** with `defmt` each event polls its receiver's READY after the timed start. A missed event's line adds
  when the access address was expected after the radio's start, when the receiver was ready, and the radio's state and
  the signal strength on the channel at the deadline. Every 10 s, besides the counters, `drift min..max of +-w us` and
  the missed events per data channel (37 counts, channel 0 first), and per PHY (1 LE 1M, 2 LE 2M, 3 LE Coded) the
  shortest and longest ready time, the receptions within an event after a packet of ours (the turnaround an
  `AUX_CONNECT_REQ` takes too) and those that missed, and the mean and weakest signal strength of the packets.
  Misses on a band of neighbouring channels point to interference; misses of receptions after ours, or no anchor more
  than a few microseconds early while late ones are heard, to the receiver's ready time. The radio's registers, MODE,
  FREQUENCY and the fast ramp-up among them, are logged once per link and after each change of the PHY.

The crate needs a nightly toolchain, which its [`rust-toolchain.toml`](rust-toolchain.toml) names, and so does a
firmware that uses it: [`src/lib.rs`](src/lib.rs) enables the unstable const trait implementations of the standard
library (`const_trait_impl`, `const_cmp`, `const_option_ops`, `const_try` and their kin), so that its `const fn`s use
the methods of `Option`, `Result`, `Ord` and `TryFrom`, `?`, `RangeInclusive::contains` for the range checks
(`const_range`) and `for` loops over ranges (`const_iter`) instead of matches, casts and while loops. Beside them it
enables default values on struct fields (`default_field_values`: each starting value stands at its field, the
constructors of `Engine`, `Responder` and `Shared` name only what varies, and `Connection` takes its scalar starting
values from its fields), `saturating_cast` and `truncate` (`integer_casts`, `integer_widen_truncate`) for the
conversions that saturate or cannot lose bits, `split_array_ref` (`split_array`) for the front of a fixed array, such as
the X coordinate of a public key, with no `Option` that cannot be `None`, and `#[rustc_unroll(never)]` (`loop_hints`) on
one loop of the host, which keeps it rolled: the coordinate flip of pairing's public keys. Its documentation, built
with rustdoc, marks each item behind a Cargo feature with that feature (`doc_cfg`). A nightly that renames or changes
one of those features breaks the build until the list there follows it.

The crate follows the main branch of every dependency (the default branch, master, where a repository has none), and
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
  request.
- **The advertising**: what it advertises (`host::adv::Content::new`: name, appearance, services, and optionally the
  TX power level with `Content::with_tx_power`) and on which schedules (`host::adv::Schedule::new` over its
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
cargo check --features coded-phy                   # stops with "the coded-phy feature needs the chip feature
                                                   # nrf52833", as does the nRF51 with coded-phy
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

Clippy runs on every crate of the workspace and every target, the tests included: what
`cargo clippy --workspace --all-targets --all-features` would check, which cannot run as such, as the chip features
exclude each other. For each chip it runs with every other feature (`data-length` only on the nRF52 chips; of the
bearer counts the highest takes effect) on the host for all targets, and on the chip's target for the libraries, as the
tests need `std`; then the same with the chip feature alone, with `defmt`, and on the nRF52 chips with each feature set
of the tests' first line, without and with `defmt`; and all of that for the nRF52833 again with `coded-phy`.

The tests hold to the same lints as the library. A test takes a value it needs out of an `Option` or a `Result` with
`assert_some!` or `assert_ok!` (`src/test_assert.rs`), which assert that it is there, and compares an `Option` or a
`Result` with `assert_eq!` where it checks one; slices are read with `get`.

Beside the tests of each rule, random and mutated input from the air goes into every parser and state machine that
takes it: every control opcode with every length in every encryption phase, and whole connection events with random
headers, lengths, CRC and MIC failures (`connection/tests/fuzz.rs`); advertising PDUs, signalling commands, L2CAP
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
returns written out; the code has no `#[allow]` or `#[expect]`.

## License

MIT or Apache-2.0, at your option.
