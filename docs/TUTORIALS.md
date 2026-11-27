[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](TUTORIALS.es.md)

<a id="instalación-de-jaltrix-120"></a>

# Installing JALTRIX 1.2.0

Real recordings of new installations, with instructions in Spanish, without audio and with cut pauses. Preserved actions are played at normal speed. You can pause to copy a command. Developer: Jan Herrera.

| Observed environment | Repository Engine | Full HD Video |
|---|---|---|
| Kali Linux 2026.3 | Snort 3.12.2.0, DAQ 3.0.24 | [Kali — 2:48](https://github.com/Lupo-SysAdmin/JALTRIX/releases/download/v1.2.0/JALTRIX-Kali-tutorial.mp4) |
| Parrot Security 7.4 | Snort 3.1.82.0, DAQ 3.0.22 | [Parrot — 3:05](https://github.com/Lupo-SysAdmin/JALTRIX/releases/download/v1.2.0/JALTRIX-Parrot-tutorial.mp4) |

The videos show the installation of the DEB, the first start without engine, the separate installation of Snort, the creation of the sensor with Polkit, the boot, the connection of alerts and the continuity of the collector when closing the interface.

<a id="comandos-de-las-instalaciones-probadas"></a>

## Commands for tested installations

From the directory containing the downloaded package:

```sh
sudo apt-get install -y ./jaltrix_1.2.0-1_all.deb
sudo apt-get install -y snort acl
snort -V
snort --daq-list
```

These commands correspond to the versions of Kali and Parrot indicated. A package called `snort` is not claimed to be Snort 3 on all distributions. If the executable is not in the desktop PATH, use "Select engine..."; in these installations it is `/usr/sbin/snort`.

On the fresh installation of Parrot, the package enabled its own `snort.service`. It was disabled with `sudo systemctl disable --now snort.service` before creating `jaltrix-sensor.service`. **Do not stop an existing sensor in use**: you can connect its alert file while preserving the service and rules.

<a id="prueba-local-reproducible"></a>

## Reproducible local test

Interface `lo`, HOME_NET `127.0.0.0/8` and this rule:

```text
alert udp any any -> any 19999 (msg:"JALTRIX - Prueba de conexion"; content:"JALTRIX_TEST"; sid:1000001; rev:1;)
```

Generate unprivileged traffic:

```sh
python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"JALTRIX_TEST", ("127.0.0.1", 19999)); s.close()'
```

In loopback, two alerts were observed per send, for incoming and outgoing traffic. The rule does not define priority: "No information" is the expected value. A loopback address must not produce public GeoIP markers.

This profile validates the local connection. To monitor a network you must choose its interface, define HOME_NET and load appropriate rules. The collector starts on login; The sensor can boot with the system.

The subsequent power-up was verified after recording the tutorials: both services recovered and each database went from four to six events when sending another test. Check [the results](VALIDATION.md).
