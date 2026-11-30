# Travelping controller qualification

Use this controller patch to test an 802.11 Local MAC WTP that advertises Local Bridging as its only forwarding mode. The patch makes Travelping request that mode in Add WLAN. The current Linux WTP's DTLS 1.2 cipher suites remain a deployment blocker.

## Reproduce the controller tests

Start at the root of this firmware project. Use Erlang/OTP 23.3.4 with rebar3, Git, a C compiler, Make and Linux development headers. The validation used Travelping's [upstream CI environment](https://github.com/travelping/capwap/blob/76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae/.github/workflows/main.yml) with base image `quay.io/travelping/alpine-erlang@sha256:27bb68d514fc2dcc72762af7b496a5a914d8f54a6f6b4dd5bb062ae4fed64094`. Run Common Test in an isolated network namespace or container. Its fixtures open listeners inside the test environment.

```sh
patch_file=$(realpath controller/travelping-local-bridge.patch)
git clone https://github.com/travelping/capwap.git
cd capwap
git checkout --detach 76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae
git apply --check "$patch_file"
git apply "$patch_file"
rebar3 compile
rebar3 do xref
rebar3 ct --suite=test/capwap_wtp_fsm_SUITE --case=local_bridge
rebar3 do ct
```

The patch also pins the Diameter compiler plugin to commit `93edf0cf4962f1adc91c96b5604e2e48a6287dcf`. The dependency in the original checkout requests its deleted `master` branch, which prevents the controller from building. Rebar reports a warning about the optional formatter requiring OTP 24.

## Results

| Check | Observed result |
| --- | --- |
| Unmodified controller build | Failed fetching the deleted Diameter compiler branch. |
| Full upstream suite with the Diameter build fix alone | 41 passed, 0 failed, 1 skipped. |
| Patched compile and cross-reference analysis | Both passed on OTP 23.3.4. |
| New case against original forwarding code | Failed. The WTP advertised only local bridging and the AC sent `802_11_tunnel`. |
| New case against patched forwarding code | Passed. After Discovery, Join, Configuration Status and Change State, the mock WTP received Add WLAN with `local_mac` and `local_bridge`. |
| Patched full Common Test suite | 42 passed, 0 failed, 1 skipped. Upstream disables the optional load generator unless explicitly configured. |

Both full test runs logged supervisor shutdown errors during teardown and exited successfully. A fresh checkout accepted the patch with `git apply --check`.

The test exercises the upstream state machine and encoded control messages over UDP using a mock data path. It does not authenticate a WTP, run a Wi-Fi station or forward user traffic. WTPs advertising multiple modes continue to use the upstream tunnel preference.

## Secure interoperability gate

The Linux WTP offers DTLS 1.2 with ECDHE-ECDSA or ECDHE-RSA, both using AES-128-GCM. The AC delegates DTLS records and the initial cookie exchange to the older [dtlsex implementation pinned in its lock file](https://github.com/travelping/capwap/blob/76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae/rebar.lock#L7-L10). Run this check from the compiled controller checkout.

```sh
erl -noshell -pa _build/default/lib/dtlsex/ebin -eval '
  application:ensure_all_started(crypto),
  S = dtlsex:cipher_suites(all),
  P = [{element(1,C), element(2,C)} || C <- S],
  Found = [K || K <- [{ecdhe_ecdsa,aes_128_gcm},{ecdhe_rsa,aes_128_gcm}],
                lists:member(K,P)],
  io:format("Catalog ~p, matching suites ~p~n", [length(S), Found]),
  halt(case Found of [] -> 1; _ -> 0 end).'
```

The compiled catalog returned `Catalog 87, matching suites []` with exit status 1. The [AC's configured suites](https://github.com/travelping/capwap/blob/76dbd075a4bfd7a4b78af6a9d7fc757357bf85ae/src/capwap_ac.erl#L1687-L1709) use AES-CBC. Adding a GCM name there cannot supply the missing record protection.

The secure gate requires a maintained DTLS transport that preserves the CAPWAP preamble, multiplexes discovery and protected records on UDP 5246, and binds each verified WTP certificate to the correct AC session. Check the negotiated version, cipher and both certificate roles, reject an untrusted peer, then observe Join, Add WLAN and a Session ID keepalive from the [separate data-path process](https://github.com/travelping/capwap-dp) on UDP 5247. A protected station association, EAPOL exchange and bidirectional traffic between a wireless client and wired host require a separate live forwarding test.

## Secondary controller

openCAPWAP at `04b6c7203e73cce604e8359cfef85359eb44fad2` also requires changes before the secure profile can be tested. With GCC 15.2 and libnl headers present, `make AC` failed on incompatible pointer types, missing declarations and invalid return types. The transport also initializes the OpenSSL methods specific to DTLS 1.0. Controller qualification remains open until a maintained transport can pass the mutual DTLS and WLAN acceptance tests. [openCAPWAP transport](https://github.com/vollero/openCAPWAP/blob/04b6c7203e73cce604e8359cfef85359eb44fad2/CWSecurity.c#L560-L576)
