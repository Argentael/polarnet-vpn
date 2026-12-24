configure_network(){
    modprobe tcp_bbr || :
    modprobe sch_fq || :
    if grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control &&
        sysctl -w net.core.default_qdisc=fq && sysctl -w net.ipv4.tcp_congestion_control=bbr; then
        printf '%s\n' net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr > /etc/sysctl.d/99-polarnet.conf
    else echo 'Warning: BBR/FQ not fully available'; fi
}
