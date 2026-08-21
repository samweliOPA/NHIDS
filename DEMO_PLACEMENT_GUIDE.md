# NHIDS Best Placement for Live Demonstration

## Best setup

Use three machines or three virtual machines:

| Machine | Purpose |
|---|---|
| Attacker | Generates controlled DoS traffic |
| Victim | Receives the traffic |
| NHIDS Sensor | Captures traffic and shows alerts |

```text
Attacker  --->  Victim
                 |
                 | traffic copy / promiscuous visibility
                 v
              NHIDS Sensor
```

## Why not install NHIDS only on the victim?

During a DoS attack the victim can slow down, freeze, or lose connectivity. If NHIDS is only installed on that same victim, the dashboard and capture engine can also be affected. A separate sensor remains stable and can continue monitoring.

## Physical lab

```text
Switch Port 1: Attacker
Switch Port 2: Victim
Switch Port 3: NHIDS sensor
```

Configure Port 3 as a SPAN/mirror destination for Port 2 traffic.

In NHIDS, select the Port 3 sensor adapter manually in **Live Packet Capture**. The app intentionally does not auto-select the default internet interface.

## Virtual lab

Use VirtualBox or VMware:

```text
VM 1: Attacker
VM 2: Victim
VM 3: NHIDS
```

Put all VMs on the same Internal/Host-only network and set the NHIDS adapter to:

```text
Promiscuous Mode: Allow All
```

Select that promiscuous NHIDS adapter in the capture screen before starting live capture.

## Rootkit module placement

Rootkit monitoring is host-based. For real deployment, install the host-monitoring module or NHIDS agent on protected endpoints. For your demo, you can demonstrate rootkit monitoring locally while DoS is observed through the network sensor.
