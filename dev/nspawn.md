# systemd-nspawn for tor

```sh
sudo pacman -S --needed arch-install-scripts

sudo mkdir -p /var/lib/machines/torbox
sudo pacstrap -c /var/lib/machines/torbox base tor less nano which git bun # nginx
sudo systemd-nspawn -D /var/lib/machines/torbox passwd root
# sudo systemd-nspawn -D /var/lib/machines/torbox useradd -m -u "$(id -u)" myuser
sudo systemd-nspawn -b -D /var/lib/machines/torbox -M torbox
# sudo machinectl start|stop|shell|status torbox

# Next edit the file /etc/tor/torrc, uncommenting the following lines:
HiddenServiceDir /var/lib/tor/hidden_service/
HiddenServicePort 80 127.0.0.1:3000 # http://example.onion:80

cat /var/lib/tor/hidden_service/hostname

systemctl enable --now tor
```

<!--pedia6pzewtieppfela4ytkm2oxzi2lqv4b7xqcm2ovizlotq4nw2sid.onion-->

```ini
# Create /etc/systemd/system/comforpedia.service
# sudo systemctl daemon-reload
# sudo systemctl enable --now comforpedia
# 
# ~/.config/systemd/user/comforpedia.service
# systemctl --user enable --now comforpedia

[Unit]
Description=Comforpedia Bun Server
After=network.target

[Service]
Type=simple
WorkingDirectory=/mnt/comforpedia
# WorkingDirectory=/home/mod/comforpedia
Environment=ADMIN_PASSWORD=your-secret-password
ExecStart=/usr/bin/bun start
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Or env file in `[Service]` section:

```ini
  EnvironmentFile=/etc/comforpedia.env
```

Then `systemctl daemon-reload && systemctl restart comforpedia`.

Systemd-nspawn:

```ini
# Create /etc/systemd/nspawn/torbox.nspawn 
[Exec]
Boot=yes

[Files]
Bind=/sandbox:/mnt
# Bind=/tmp/.X11-unix

[Network]
Private=no
VirtualEthernet=no

# [Network]
# VirtualEthernet=yes
```
