# Midea dehumidifier Go SDK

Go client and CLI for local Midea A1 dehumidifiers using the authenticated v3 LAN protocol. The SDK reads power, the humidity setpoint, ambient humidity and temperature, and tank status when the unit reports it. It can set power and target humidity, preserving the other settings represented by the A1 write command.

```sh
go install github.com/jpillora/midea-dehumidifier-go-sdk/cmd/midea-dehumidifier@latest
midea-dehumidifier 192.168.1.50
midea-dehumidifier -read 192.168.1.50
```

Discovery works without credentials. A state read requires `MIDEA_LAN_TOKEN` and `MIDEA_LAN_KEY` in the environment. These are the appliance's LAN credentials, with 128 and 64 hexadecimal characters respectively. The [midea-local CLI](https://github.com/midea-lan/midea-local#command-line-tool) can retrieve and cache them for a device paired to your SmartHome account. Keep the cache private. The SDK connects directly to the device for normal operation.

Use `midea.Discover` to build a `Device`, then `midea.NewClient`, `ReadState`, `SetPower`, or `SetHumidity`. `Update` applies both changes as one transaction. For Home Assistant, see the [add-on](https://github.com/jpillora/midea-dehumidifier-homeassistant-addon).

The A1 message layout and v3 handshake follow [midea-local](https://github.com/midea-lan/midea-local). The discovery message is shared with that upstream. Its MIT license is included in `LICENSE.midea-local`.
