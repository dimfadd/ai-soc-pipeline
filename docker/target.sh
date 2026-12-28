# Kata sandi akun uji dibuat ulang dari LAB_SSH_PASSWORD setiap kontainer menyala.
echo "labuser:${LAB_SSH_PASSWORD:?isi LAB_SSH_PASSWORD di .env}" | chpasswd
printf 'PasswordAuthentication yes\nMaxStartups 100:30:200\nPerSourcePenalties no\nUseDNS no\n' > /etc/ssh/sshd_config.d/lab.conf
/usr/sbin/sshd
exec nginx -g 'daemon off;'
