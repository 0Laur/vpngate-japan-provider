# VPN Gate Japan provider

The workflow refreshes `japan.json` every three hours. Each published node comes from the public VPN Gate directory, accepts TCP OpenVPN, is classified as a non-hosting Japanese network, and returns the expected IP through a real HTTPS request over Mihomo. Failed runs preserve the last successful pool.

`japan.json` is a Mihomo proxy provider. Use a recent Mihomo core and set the provider's `override.dialer-proxy` to your own upstream group when chaining it. The upstream credentials and client configuration belong in the client profile.

VPN Gate nodes are provided by volunteers. See the [VPN Gate directory](https://www.vpngate.net/en/) and [logging policy](https://www.vpngate.net/en/about_abuse.aspx).
