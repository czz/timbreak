#!/system/bin/sh
cd /data/local/tmp/ops || exit 1
dd if=/dev/zero of=/dev/amp/shm_dbg bs=4096 count=4096 2>/dev/null
echo 'echo 1 > /sys/kernel/debug/tracing/events/kmem/kmem_cache_alloc/enable;echo 1 > /sys/kernel/debug/tracing/events/kmem/kmalloc/enable;echo 512 > /sys/kernel/debug/tracing/buffer_size_kb;echo 1 > /sys/kernel/debug/tracing/tracing_on;echo EN_DONE > /dev/amp/o;sleep 2147483' > /dev/amp/shm_dbg
LD_PRELOAD=./dbhook.so ./rcmd-multi "umask 0;:>/dev/amp/o;sh /dev/amp/shm_dbg&"
sleep 2
ps | grep "S ampservice" || { echo "AMPSERVICE DEAD/WEDGED"; exit 1; }
sleep 2
cat /dev/amp/o
cat /sys/kernel/debug/tracing/events/kmem/kmem_cache_alloc/enable
cat /sys/kernel/debug/tracing/events/kmem/kmalloc/enable
