"""Local adversarial tests; no network, Go compilation, root or daemons."""

import copy
import datetime
from datetime import timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import build_oci_tools as build  # noqa: E402
import qualify_oci_tools as runtime  # noqa: E402
import oci_vulnerability as vulnerability  # noqa: E402
import oci_header_disposition as headers  # noqa: E402


NEW_HEADER_REVIEW_FILES = {
    "CVE-2026-100081": ["drivers/net/xen-netback/interface.c", "drivers/net/xen-netback/xenbus.c"],
    "CVE-2026-98890": ["drivers/net/wireless/marvell/libertas/tx.c"],
    "CVE-2026-98993": ["fs/namespace.c", "include/linux/mount.h"],
    "CVE-2026-98996": ["fs/pnode.c"],
    "CVE-2026-98999": ["drivers/gpu/drm/xe/xe_bo.c"],
    "CVE-2026-99002": ["drivers/gpu/drm/vmwgfx/vmwgfx_cursor_plane.c"],
    "CVE-2026-99014": ["net/bluetooth/hci_core.c", "net/bluetooth/hci_sync.c"],
    "CVE-2026-99027": ["drivers/net/team/team_core.c"],
    "CVE-2026-99083": ["fs/smb/server/smb2pdu.c"],
    "CVE-2026-99109": ["fs/smb/client/cifssmb.c"],
    "CVE-2026-99110": ["fs/smb/client/cifssmb.c"],
    "CVE-2026-99117": ["net/bridge/br_multicast.c"],
    "CVE-2026-99126": ["drivers/s390/net/ctcm_mpc.c"],
    "CVE-2026-99128": ["net/sctp/inqueue.c"],
    "CVE-2026-99138": ["net/ipv4/tcp.c", "net/ipv4/tcp_dctcp.c"],
    "CVE-2026-99147": ["drivers/gpu/drm/drm_exec.c", "include/drm/drm_exec.h"],
    "CVE-2026-99152": ["drivers/scsi/libiscsi.c"],
    "CVE-2026-99153": ["drivers/scsi/libiscsi.c"],
    "CVE-2026-99154": ["drivers/scsi/libiscsi.c"],
    "CVE-2026-99166": ["net/rds/rdma_transport.c"],
    "CVE-2026-99167": ["net/sched/act_api.c"],
    "CVE-2026-99203": ["fs/pipe.c"],
    "CVE-2026-99212": ["net/rds/rdma_transport.c"],
    "CVE-2026-99213": ["net/vmw_vsock/af_vsock.c"],
    "CVE-2026-99218": ["fs/coredump.c"],
    "CVE-2026-99227": ["io_uring/waitid.c"],
    "CVE-2026-99231": ["io_uring/waitid.c"],
    "CVE-2026-99236": ["kernel/trace/trace_events_filter.c",
                       "tools/testing/selftests/ftrace/test.d/filter/event-filter-incomplete.tc"],
    "CVE-2026-99239": ["net/bluetooth/l2cap_core.c", "net/bluetooth/l2cap_sock.c"],
    "CVE-2026-99260": ["fs/ntfs/ea.c"],
    "CVE-2026-99270": ["net/ipv4/inet_connection_sock.c"],
    "CVE-2026-99272": ["fs/smb/client/smb2pdu.c"],
    "CVE-2026-99274": ["fs/smb/client/smb2ops.c"],
    "CVE-2026-99275": ["fs/smb/client/smb2misc.c", "fs/smb/client/smb2pdu.c"],
    "CVE-2026-99282": ["net/sched/sch_teql.c"],
    "CVE-2026-99284": ["net/core/skbuff.c"],
    "CVE-2026-99287": ["drivers/net/xen-netback/netback.c"],
    "CVE-2026-99288": ["net/ipv4/inet_connection_sock.c", "net/ipv4/inet_hashtables.c",
                       "net/ipv4/syncookies.c", "net/ipv4/tcp_input.c",
                       "net/ipv6/inet6_hashtables.c"],
    "CVE-2026-99292": ["fs/smb/client/cifsacl.c"],
    "CVE-2026-99295": ["fs/smb/client/transport.c"],
    "CVE-2026-99302": ["drivers/nvme/target/rdma.c"],
    "CVE-2026-99304": ["fs/ceph/snap.c"],
    "CVE-2026-99306": ["fs/ceph/mdsmap.c"],
    "CVE-2026-99310": ["fs/nfsd/nfs4state.c"],
    "CVE-2026-99311": ["fs/udf/inode.c"],
}

# Eighth batch: the 80 advisories the refreshed scanner database reports for this package.
EIGHTH_HEADER_REVIEW_FILES = {
    "CVE-2026-139281": ["net/ipv6/netfilter/nf_conntrack_reasm.c"],
    "CVE-2026-143414": ["fs/ntfs3/index.c"],
    "CVE-2026-143426": ["drivers/vhost/vringh.c"],
    "CVE-2026-143434": ["drivers/net/ethernet/broadcom/asp2/bcmasp_intf.c"],
    "CVE-2026-143440": ["drivers/net/wireless/mediatek/mt76/mt76x02_mac.c"],
    "CVE-2026-143441": ["drivers/net/wireless/mediatek/mt76/mt7915/main.c"],
    "CVE-2026-143448": ["drivers/infiniband/hw/bnxt_re/ib_verbs.c", "drivers/infiniband/hw/bnxt_re/qplib_sp.c"],
    "CVE-2026-143461": ["net/core/skbuff.c"],
    "CVE-2026-143466": ["include/linux/net.h", "net/core/sock.c", "net/ipv4/af_inet.c", "net/ipv6/af_inet6.c", "net/ipv6/ipv6_sockglue.c"],
    "CVE-2026-143471": ["include/net/ip_vs.h", "net/netfilter/ipvs/ip_vs_conn.c", "net/netfilter/ipvs/ip_vs_sync.c"],
    "CVE-2026-143477": ["fs/ext4/inline.c", "fs/ext4/xattr.c"],
    "CVE-2026-143483": ["sound/core/timer.c"],
    "CVE-2026-143489": ["drivers/gpu/drm/i915/i915_vma.c", "drivers/gpu/drm/i915/i915_vma_types.h"],
    "CVE-2026-143490": ["drivers/vhost/vhost.c"],
    "CVE-2026-143504": ["fs/smb/client/smb2transport.c", "fs/smb/client/transport.c"],
    "CVE-2026-143507": ["drivers/target/iscsi/iscsi_target_nego.c"],
    "CVE-2026-143510": ["drivers/nvme/target/admin-cmd.c", "drivers/nvme/target/pr.c"],
    "CVE-2026-143514": ["drivers/nvme/target/tcp.c"],
    "CVE-2026-143516": ["drivers/nvme/target/fc.c"],
    "CVE-2026-143522": ["include/linux/skbuff.h", "include/net/dropreason-core.h", "net/core/dev.c", "net/ipv4/ip_input.c", "net/ipv6/ip6_input.c"],
    "CVE-2026-143524": ["drivers/net/ethernet/freescale/gianfar.c"],
    "CVE-2026-143528": ["lib/test_xarray.c", "lib/xarray.c"],
    "CVE-2026-143532": ["include/net/inet_hashtables.h", "net/ipv4/inet_connection_sock.c"],
    "CVE-2026-143534": ["net/sctp/socket.c"],
    "CVE-2026-143542": ["drivers/scsi/mpi3mr/mpi3mr.h", "drivers/scsi/mpi3mr/mpi3mr_fw.c"],
    "CVE-2026-143551": ["drivers/infiniband/ulp/srpt/ib_srpt.c", "drivers/infiniband/ulp/srpt/ib_srpt.h"],
    "CVE-2026-143552": ["drivers/infiniband/ulp/srpt/ib_srpt.c"],
    "CVE-2026-143553": ["drivers/infiniband/ulp/srpt/ib_srpt.c"],
    "CVE-2026-143554": ["drivers/infiniband/sw/siw/siw.h", "drivers/infiniband/sw/siw/siw_mem.c"],
    "CVE-2026-143556": ["include/asm-generic/tlb.h", "include/linux/mm.h", "mm/memory.c", "mm/mmu_gather.c"],
    "CVE-2026-143557": ["include/linux/mm.h", "mm/gup.c"],
    "CVE-2026-143558": ["fs/fuse/dev.c", "include/linux/mm.h", "mm/filemap.c", "mm/internal.h", "mm/shmem.c"],
    "CVE-2026-143559": ["include/linux/mm.h", "mm/filemap.c", "mm/folio.c", "mm/huge_memory.c", "mm/memory.c", "mm/migrate.c", "mm/userfaultfd.c"],
    "CVE-2026-143568": ["mm/filemap.c"],
    "CVE-2026-143571": ["arch/powerpc/kvm/book3s_hv.c"],
    "CVE-2026-143572": ["arch/powerpc/kvm/book3s_hv_nested.c"],
    "CVE-2026-143574": ["include/net/ip_vs.h", "net/netfilter/ipvs/ip_vs_ctl.c"],
    "CVE-2026-143575": ["net/netfilter/ipvs/ip_vs_sync.c"],
    "CVE-2026-143578": ["net/netfilter/ipvs/ip_vs_ftp.c"],
    "CVE-2026-143582": ["net/mac802154/llsec.c"],
    "CVE-2026-143604": ["fs/fuse/readdir.c"],
    "CVE-2026-143606": ["drivers/video/fbdev/vfb.c"],
    "CVE-2026-143620": ["drivers/bluetooth/hci_qca.c"],
    "CVE-2026-143624": ["sound/soc/qcom/qdsp6/q6asm-dai.c"],
    "CVE-2026-143625": ["sound/soc/qcom/qdsp6/q6apm-dai.c"],
    "CVE-2026-143630": ["drivers/gpu/drm/vmwgfx/vmwgfx_surface.c"],
    "CVE-2026-143632": ["drivers/gpu/drm/vmwgfx/vmwgfx_execbuf.c"],
    "CVE-2026-143633": ["drivers/gpu/drm/vmwgfx/vmwgfx_execbuf.c", "drivers/gpu/drm/vmwgfx/vmwgfx_shader.c", "drivers/gpu/drm/vmwgfx/vmwgfx_streamoutput.c"],
    "CVE-2026-143638": ["drivers/gpu/drm/vmwgfx/vmwgfx_resource.c"],
    "CVE-2026-143639": ["drivers/gpu/drm/vmwgfx/vmwgfx_gem.c"],
    "CVE-2026-143642": ["drivers/gpu/drm/vc4/vc4_validate.c"],
    "CVE-2026-143643": ["drivers/gpu/drm/vc4/vc4_crtc.c"],
    "CVE-2026-143645": ["drivers/gpu/drm/amd/amdkfd/kfd_priv.h", "drivers/gpu/drm/amd/amdkfd/kfd_svm.c"],
    "CVE-2026-143647": ["drivers/gpu/drm/amd/amdkfd/kfd_migrate.c"],
    "CVE-2026-143661": ["drivers/gpu/drm/scheduler/sched_rq.c"],
    "CVE-2026-143663": ["drivers/gpu/drm/radeon/radeon_atombios.c"],
    "CVE-2026-143675": ["drivers/net/ethernet/broadcom/tg3.c"],
    "CVE-2026-143678": ["net/core/skmsg.c"],
    "CVE-2026-143681": ["net/core/filter.c"],
    "CVE-2026-143697": ["kernel/bpf/cgroup.c"],
    "CVE-2026-143702": ["include/linux/bpf.h", "include/linux/btf.h", "kernel/bpf/btf.c", "kernel/bpf/core.c", "kernel/bpf/syscall.c"],
    "CVE-2026-143703": ["kernel/bpf/syscall.c", "kernel/bpf/verifier.c"],
    "CVE-2026-143705": ["net/ipv4/af_inet.c", "net/ipv6/af_inet6.c"],
    "CVE-2026-143717": ["net/core/sock_reuseport.c"],
    "CVE-2026-143720": ["fs/btrfs/reflink.c"],
    "CVE-2026-143725": ["sound/soc/fsl/fsl_easrc.c"],
    "CVE-2026-143726": ["sound/soc/fsl/fsl_asrc.c"],
    "CVE-2026-143743": ["include/linux/skbuff.h", "net/core/skbuff.c"],
    "CVE-2026-143753": ["drivers/net/ethernet/mellanox/mlx5/core/en_accel/en_accel.h", "drivers/net/ethernet/mellanox/mlx5/core/en_accel/ktls_txrx.h", "drivers/net/ethernet/mellanox/mlx5/core/en_rx.c"],
    "CVE-2026-143754": ["drivers/net/ethernet/broadcom/bcm4908_enet.c"],
    "CVE-2026-143755": ["drivers/net/ethernet/broadcom/bcm4908_enet.c"],
    "CVE-2026-143758": ["drivers/net/ethernet/chelsio/cxgb4/cxgb4_ethtool.c"],
    "CVE-2026-143763": ["net/bluetooth/hci_sync.c", "net/bluetooth/mgmt.c"],
    "CVE-2026-143765": ["net/bluetooth/hci_core.c"],
    "CVE-2026-143777": ["include/net/bluetooth/hci_core.h", "net/bluetooth/hci_core.c", "net/bluetooth/hci_event.c", "net/bluetooth/smp.c"],
    "CVE-2026-143780": ["net/bluetooth/hci_core.c"],
    "CVE-2026-143781": ["net/bluetooth/mgmt.c"],
    "CVE-2026-145903": ["drivers/irqchip/irq-gic-v4.c"],
    "CVE-2026-145913": ["fs/nfs/flexfilelayout/flexfilelayout.c", "fs/nfs/flexfilelayout/flexfilelayout.h"],
    "CVE-2026-145919": ["include/net/bluetooth/l2cap.h", "net/bluetooth/l2cap_core.c"],
}

# Ninth batch: the five Xen advisories the 2026-12-14 scanner database reports for
# this unchanged package. Every affected path is Xen implementation source.
NINTH_HEADER_REVIEW_FILES = {
    "CVE-2026-145923": ["drivers/xen/events/events_base.c"],
    "CVE-2026-145924": ["drivers/xen/xen-pciback/conf_space.c"],
    "CVE-2026-145925": ["drivers/net/xen-netback/common.h",
                        "drivers/net/xen-netback/interface.c",
                        "drivers/net/xen-netback/netback.c"],
    "CVE-2026-145926": ["drivers/net/xen-netback/hash.c",
                        "drivers/net/xen-netback/interface.c"],
    "CVE-2026-145927": ["drivers/block/xen-blkback/xenbus.c"],
}

# Tenth batch: the 48 kernel advisories the 2026-12-17 scanner database reports
# for this unchanged package. Every path is kernel implementation source; none is
# an exported UAPI path or a packaged header.
TENTH_HEADER_REVIEW_FILES = {
    "CVE-2026-145930": ["net/tls/tls_sw.c"],
    "CVE-2026-145931": ["fs/ntfs3/attrib.c"],
    "CVE-2026-145951": ["net/ipv4/udp_offload.c"],
    "CVE-2026-145964": ["fs/9p/vfs_inode_dotl.c"],
    "CVE-2026-145992": ["drivers/usb/renesas_usbhs/mod_host.c"],
    "CVE-2026-145997": ["drivers/usb/dwc2/hcd.c"],
    "CVE-2026-146010": ["net/mptcp/subflow.c"],
    "CVE-2026-146014": ["net/mptcp/protocol.c"],
    "CVE-2026-146025": [
        "drivers/target/iscsi/iscsi_target.c",
        "drivers/target/iscsi/iscsi_target_erl0.c",
        "drivers/target/iscsi/iscsi_target_erl0.h",
        "drivers/target/iscsi/iscsi_target_login.c",
        "include/target/iscsi/iscsi_target_core.h",
    ],
    "CVE-2026-146027": [
        "include/net/xfrm.h",
        "net/xfrm/xfrm_compat.c",
        "net/xfrm/xfrm_state.c",
    ],
    "CVE-2026-146036": ["net/core/skbuff.c"],
    "CVE-2026-146038": ["include/linux/skbuff_ref.h", "net/core/skbuff.c"],
    "CVE-2026-146050": ["drivers/target/target_core_sbc.c"],
    "CVE-2026-146062": ["drivers/firewire/core-topology.c"],
    "CVE-2026-146063": [
        "include/linux/bpf_lsm.h",
        "kernel/bpf/bpf_inode_storage.c",
        "security/bpf/hooks.c",
    ],
    "CVE-2026-146079": ["drivers/gpu/drm/xe/xe_guc_submit.c"],
    "CVE-2026-146082": ["drivers/gpu/drm/xe/xe_migrate.c"],
    "CVE-2026-146083": ["net/core/dev.c"],
    "CVE-2026-146090": ["net/tipc/link.c"],
    "CVE-2026-146105": ["drivers/nvme/host/auth.c"],
    "CVE-2026-146107": ["drivers/nvme/target/fc.c"],
    "CVE-2026-146116": ["net/xfrm/xfrm_device.c", "net/xfrm/xfrm_state.c"],
    "CVE-2026-146117": ["include/net/xfrm.h", "net/xfrm/xfrm_state.c"],
    "CVE-2026-146123": ["fs/ext4/file.c"],
    "CVE-2026-146131": ["net/mac802154/scan.c"],
    "CVE-2026-146132": ["net/mac802154/scan.c"],
    "CVE-2026-146140": ["net/bluetooth/rfcomm/sock.c"],
    "CVE-2026-146141": ["net/bluetooth/rfcomm/tty.c"],
    "CVE-2026-146151": ["net/xfrm/xfrm_policy.c", "net/xfrm/xfrm_state.c"],
    "CVE-2026-146152": ["net/xfrm/xfrm_policy.c"],
    "CVE-2026-146153": ["net/xfrm/xfrm_user.c"],
    "CVE-2026-146163": ["net/mptcp/protocol.c", "net/mptcp/protocol.h", "net/mptcp/subflow.c"],
    "CVE-2026-146166": ["net/ipv4/inet_connection_sock.c"],
    "CVE-2026-146167": ["net/ipv4/inet_timewait_sock.c"],
    "CVE-2026-146174": ["drivers/usb/usbip/vhci_rx.c"],
    "CVE-2026-146177": ["net/core/skbuff.c"],
    "CVE-2026-146178": ["net/core/skbuff.c"],
    "CVE-2026-146180": ["include/linux/migrate.h", "mm/migrate_device.c"],
    "CVE-2026-146195": ["mm/hugetlb.c"],
    "CVE-2026-146197": ["fs/hugetlbfs/inode.c"],
    "CVE-2026-146199": ["kernel/fork.c"],
    "CVE-2026-146206": ["net/openvswitch/actions.c"],
    "CVE-2026-146209": ["net/key/af_key.c"],
    "CVE-2026-146212": ["drivers/nvme/target/zns.c"],
    "CVE-2026-146213": ["drivers/nvme/target/tcp.c"],
    "CVE-2026-146224": ["arch/arm64/kvm/vgic/vgic.c"],
    "CVE-2026-146226": ["drivers/irqchip/irq-gic-v3-its.c"],
    "CVE-2026-146227": ["arch/arm64/kvm/vgic/vgic-its.c"],
}

# Eleventh batch: the six KVM advisories the 2026-12-20 scanner database raises
# from MEDIUM to HIGH without publishing a fix.
ELEVENTH_HEADER_REVIEW_FILES = {
    "CVE-2026-146231": ["virt/kvm/kvm_main.c", "virt/kvm/kvm_mm.h", "virt/kvm/pfncache.c"],
    "CVE-2026-146232": ["arch/x86/kvm/mmu/mmu.c"],
    "CVE-2026-146233": ["arch/x86/kvm/mmu/mmu.c"],
    "CVE-2026-146234": ["arch/loongarch/kvm/mmu.c"],
    "CVE-2026-146236": ["arch/x86/kvm/lapic.c"],
    "CVE-2026-146237": ["arch/x86/kvm/lapic.c"],
}

# Twelfth batch: the 44 advisories the 2026-12-26 scanner database adds for
# linux-libc-dev 6.8.0-163.163 without publishing a fix.
TWELFTH_HEADER_REVIEW_FILES = {
    "CVE-2026-146241": ["drivers/hid/hid-logitech-hidpp.c"],
    "CVE-2026-146252": ["drivers/bluetooth/hci_serdev.c"],
    "CVE-2026-146271": ["fs/smb/client/cifsglob.h", "fs/smb/client/misc.c", "fs/smb/client/smb2ops.c"],
    "CVE-2026-146272": ["fs/smb/client/cifsacl.c"],
    "CVE-2026-146273": ["fs/smb/server/smb2pdu.c"],
    "CVE-2026-146289": ["net/mptcp/protocol.c"],
    "CVE-2026-146294": ["kernel/events/core.c"],
    "CVE-2026-146325": ["drivers/nvme/host/pr.c"],
    "CVE-2026-146326": ["drivers/nvme/host/tcp.c"],
    "CVE-2026-146330": ["drivers/nvme/host/fc.c"],
    "CVE-2026-146331": ["drivers/mmc/host/sh_mmcif.c"],
    "CVE-2026-146336": ["drivers/memstick/core/ms_block.c"],
    "CVE-2026-146339": ["drivers/memstick/core/mspro_block.c"],
    "CVE-2026-146340": ["drivers/memstick/core/mspro_block.c"],
    "CVE-2026-146366": ["include/linux/mm_inline.h", "include/linux/mm_types.h", "kernel/fork.c", "mm/rmap.c"],
    "CVE-2026-146370": ["drivers/net/ethernet/freescale/fec_main.c"],
    "CVE-2026-146371": ["drivers/net/ethernet/mediatek/mtk_eth_soc.c"],
    "CVE-2026-146372": ["drivers/net/ethernet/freescale/dpaa2/dpaa2-xsk.c"],
    "CVE-2026-146373": ["net/ipv4/ip_output.c", "net/ipv6/ip6_output.c"],
    "CVE-2026-146376": ["net/rds/tcp.h", "net/rds/tcp_recv.c"],
    "CVE-2026-146390": ["net/ipv4/inet_hashtables.c"],
    "CVE-2026-146394": ["net/mac802154/rx.c"],
    "CVE-2026-156717": ["net/6lowpan/6lowpan_i.h", "net/6lowpan/core.c"],
    "CVE-2026-156739": ["drivers/usb/gadget/function/f_ncm.c"],
    "CVE-2026-156755": ["drivers/usb/gadget/function/u_audio.c"],
    "CVE-2026-157363": ["drivers/gpu/drm/xe/xe_vm.c"],
    "CVE-2026-157367": ["drivers/gpu/drm/nouveau/nouveau_fence.c"],
    "CVE-2026-157387": ["drivers/gpu/drm/amd/amdkfd/kfd_migrate.c"],
    "CVE-2026-157400": ["drivers/gpu/drm/v3d/v3d_drv.h", "drivers/gpu/drm/v3d/v3d_sched.c", "drivers/gpu/drm/v3d/v3d_submit.c"],
    "CVE-2026-157425": ["drivers/target/iscsi/iscsi_target_nego.c"],
    "CVE-2026-157440": ["net/sctp/outqueue.c"],
    "CVE-2026-157441": ["drivers/net/ethernet/pensando/ionic/ionic_dev.h", "drivers/net/ethernet/pensando/ionic/ionic_ethtool.c", "drivers/net/ethernet/pensando/ionic/ionic_lif.c"],
    "CVE-2026-157451": ["sound/pci/ctxfi/cttimer.c"],
    "CVE-2026-157452": ["sound/core/seq/seq_clientmgr.c", "sound/core/seq/seq_queue.c", "sound/core/seq/seq_queue.h"],
    "CVE-2026-157453": ["sound/core/oss/pcm_oss.c", "sound/core/pcm_native.c"],
    "CVE-2026-157454": ["sound/core/pcm_memory.c"],
    "CVE-2026-157455": ["sound/core/pcm_native.c"],
    "CVE-2026-157469": ["net/ipv4/udp.c", "net/ipv6/udp.c"],
    "CVE-2026-157480": ["kernel/sched/core.c"],
    "CVE-2026-157490": ["fs/ext4/fast_commit.c"],
    "CVE-2026-157494": ["fs/ext4/inline.c"],
    "CVE-2026-157495": ["fs/ext4/super.c"],
    "CVE-2026-157501": ["fs/ext4/indirect.c"],
    "CVE-2026-157503": ["fs/ext4/xattr.c"],
}


# Thirteenth batch: the 32 advisories the 2026-12-29 scanner database adds
# for linux-libc-dev 6.8.0-163.163 without publishing a fix.
THIRTEENTH_HEADER_REVIEW_FILES = {
    "CVE-2026-157508": ['fs/ext4/extents.c'],
    "CVE-2026-157513": ['fs/ext4/inode.c'],
    "CVE-2026-157517": ['kernel/events/core.c'],
    "CVE-2026-157527": ['drivers/net/amt.c', 'include/net/amt.h'],
    "CVE-2026-157529": ['drivers/net/amt.c', 'include/net/amt.h'],
    "CVE-2026-157530": ['drivers/net/amt.c'],
    "CVE-2026-157541": ['drivers/net/ethernet/stmicro/stmmac/common.h', 'drivers/net/ethernet/stmicro/stmmac/dwmac4_dma.h', 'drivers/net/ethernet/stmicro/stmmac/dwmac4_lib.c', 'drivers/net/ethernet/stmicro/stmmac/stmmac_main.c'],
    "CVE-2026-157545": ['drivers/net/ethernet/mellanox/mlx5/core/en_rep.c', 'drivers/net/ethernet/mellanox/mlx5/core/lib/devcom.c', 'drivers/net/ethernet/mellanox/mlx5/core/lib/devcom.h'],
    "CVE-2026-157551": ['net/sctp/sm_statefuns.c'],
    "CVE-2026-157561": ['net/netfilter/ipvs/ip_vs_core.c', 'net/netfilter/ipvs/ip_vs_proto_sctp.c', 'net/netfilter/ipvs/ip_vs_proto_tcp.c', 'net/netfilter/ipvs/ip_vs_proto_udp.c'],
    "CVE-2026-157562": ['net/core/filter.c'],
    "CVE-2026-157566": ['net/core/filter.c'],
    "CVE-2026-157574": ['net/bluetooth/hci_conn.c'],
    "CVE-2026-157576": ['lib/xarray.c'],
    "CVE-2026-157585": ['net/core/skmsg.c'],
    "CVE-2026-157594": ['net/core/skmsg.c'],
    "CVE-2026-157596": ['drivers/infiniband/hw/irdma/verbs.c'],
    "CVE-2026-157597": ['drivers/infiniband/hw/irdma/verbs.c'],
    "CVE-2026-157598": ['drivers/infiniband/hw/mlx4/mr.c'],
    "CVE-2026-157599": ['drivers/infiniband/hw/irdma/hw.c', 'drivers/infiniband/hw/irdma/utils.c'],
    "CVE-2026-157600": ['drivers/infiniband/hw/irdma/ctrl.c', 'drivers/infiniband/hw/irdma/defs.h', 'drivers/infiniband/hw/irdma/verbs.c'],
    "CVE-2026-157603": ['drivers/infiniband/hw/bnxt_re/ib_verbs.c'],
    "CVE-2026-157606": ['drivers/infiniband/hw/mthca/mthca_memfree.c'],
    "CVE-2026-157638": ['include/net/ip.h'],
    "CVE-2026-157639": ['drivers/net/ethernet/intel/ice/ice_lag.c'],
    "CVE-2026-157643": ['net/netfilter/nfnetlink_queue.c'],
    "CVE-2026-157651": ['Documentation/networking/device_drivers/ethernet/mellanox/mlx5/counters.rst', 'drivers/net/ethernet/mellanox/mlx5/core/en_txrx.c'],
    "CVE-2026-157659": ['drivers/net/ethernet/mellanox/mlx5/core/rdma.c'],
    "CVE-2026-157664": ['net/ipv4/tcp_ipv4.c', 'net/ipv6/tcp_ipv6.c'],
    "CVE-2026-157671": ['drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec.c', 'drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec.h', 'drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_offload.c'],
    "CVE-2026-157678": ['drivers/usb/host/xhci.c'],
    "CVE-2026-157680": ['net/mac80211/cfg.c'],
}

# Extension batch: the two advisories published after the 45-ID review.
HEADER_REVIEW_EXTENSION_FILES = {
    "CVE-2026-99312": ["arch/x86/kvm/x86.c"],
    "CVE-2026-99317": ["include/sound/hwdep.h", "sound/core/hwdep.c"],
}

# Fourth batch: the 42 advisories published after the 155-ID review.
UNFIXED_HEADER_REVIEW_FILES = {
    "CVE-2026-139770": ["fs/dlm/lock.c"],
    "CVE-2026-139775": ["arch/microblaze/kernel/ptrace.c"],
    "CVE-2026-139782": ["drivers/comedi/drivers/addi_apci_3xxx.c"],
    "CVE-2026-139786": [
        "Documentation/mm/process_addrs.rst",
        "include/linux/mm_types.h",
        "include/linux/mmap_lock.h",
        "mm/mmap_lock.c",
        "tools/testing/vma/include/dup.h",
        "tools/testing/vma/shared.c",
    ],
    "CVE-2026-139788": [
        "include/net/cipso_ipv4.h",
        "include/net/netlabel.h",
        "net/ipv4/cipso_ipv4.c",
        "net/netlabel/netlabel_kapi.c",
        "security/selinux/netlabel.c",
        "security/smack/smack_lsm.c",
    ],
    "CVE-2026-139792": ["sound/core/pcm.c", "sound/core/pcm_local.h", "sound/core/pcm_native.c"],
    "CVE-2026-139795": [
        "drivers/net/ethernet/microsoft/mana/gdma_main.c",
        "drivers/net/ethernet/microsoft/mana/hw_channel.c",
        "drivers/net/ethernet/microsoft/mana/mana_en.c",
        "drivers/net/ethernet/microsoft/mana/mana_ethtool.c",
        "include/net/mana/gdma.h",
        "include/net/mana/mana.h",
    ],
    "CVE-2026-139801": ["arch/x86/kvm/svm/nested.c", "arch/x86/kvm/svm/svm.c", "arch/x86/kvm/svm/svm.h"],
    "CVE-2026-99812": ["fs/ntfs3/attrib.c"],
    "CVE-2026-99813": ["fs/ntfs3/inode.c"],
    "CVE-2026-99814": ["fs/ntfs3/fsntfs.c"],
    "CVE-2026-99815": ["fs/ntfs3/xattr.c"],
    "CVE-2026-99816": ["fs/ntfs3/frecord.c"],
    "CVE-2026-99819": ["fs/ntfs3/inode.c"],
    "CVE-2026-99820": ["fs/ocfs2/alloc.c"],
    "CVE-2026-99821": ["fs/ceph/inode.c"],
    "CVE-2026-99822": ["net/sctp/socket.c"],
    "CVE-2026-99835": ["net/packet/af_packet.c"],
    "CVE-2026-99851": ["drivers/nvme/target/auth.c", "drivers/nvme/target/fabrics-cmd-auth.c"],
    "CVE-2026-99852": ["drivers/nvme/target/io-cmd-bdev.c"],
    "CVE-2026-99854": ["drivers/nvme/target/fc.c"],
    "CVE-2026-99857": ["drivers/nvme/target/fc.c"],
    "CVE-2026-99858": ["drivers/nvme/target/rdma.c"],
    "CVE-2026-99860": [
        "include/net/inet_frag.h",
        "include/net/xfrm.h",
        "net/ipv4/inet_fragment.c",
        "net/ipv4/ip_fragment.c",
        "net/ipv6/reassembly.c",
    ],
    "CVE-2026-99861": ["fs/ntfs3/fslog.c"],
    "CVE-2026-99862": ["fs/ntfs3/fslog.c"],
    "CVE-2026-99863": ["fs/ntfs3/fslog.c"],
    "CVE-2026-99889": ["fs/ceph/xattr.c"],
    "CVE-2026-99890": ["fs/ceph/mds_client.c"],
    "CVE-2026-99891": ["fs/ceph/mdsmap.c"],
    "CVE-2026-99894": ["net/ceph/osdmap.c"],
    "CVE-2026-99895": ["net/ceph/osdmap.c"],
    "CVE-2026-99896": ["fs/ceph/mds_client.c"],
    "CVE-2026-99901": ["net/ceph/osd_client.c"],
    "CVE-2026-99902": ["net/ceph/osd_client.c"],
    "CVE-2026-99904": ["fs/ceph/crypto.c"],
    "CVE-2026-99915": ["mm/page_vma_mapped.c"],
    "CVE-2026-99943": ["net/ipv4/ipmr.c"],
    "CVE-2026-99950": ["kernel/ucount.c"],
    "CVE-2026-99957": ["drivers/net/wwan/iosm/iosm_ipc_protocol_ops.c"],
    "CVE-2026-99979": ["net/ipv6/addrconf.c"],
    "CVE-2026-99990": ["sound/synth/emux/emux.c", "sound/synth/emux/soundfont.c"],
}

# Sixth batch: the 13 advisories published after the 42-ID review.
# The original CNA evidence anchor never moves. The exported-header diff anchor
# records the last refresh: the package and its exported headers did not change
# for the 2026-12-29 scanner database, so the digest covers the empty canonical
# diff (sha256 of "[]").
ORIGINAL_CNA_EVIDENCE_SHA256 = "31ef9fd4d4ed4e60e0075bbca28f10b310894745d4caf62a2497f5328e78863d"
EXPORTED_HEADER_DIFF_SHA256 = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"

SIXTH_HEADER_REVIEW_FILES = {
    "CVE-2026-142790": ["fs/smb/client/readdir.c"],
    "CVE-2026-142808": ["drivers/hid/hid-logitech-dj.c"],
    "CVE-2026-142815": ["fs/smb/server/connection.c", "fs/smb/server/connection.h", "fs/smb/server/transport_tcp.c"],
    "CVE-2026-142820": ["kernel/debug/gdbstub.c"],
    "CVE-2026-142844": ["drivers/net/wireless/mediatek/mt76/mt76x02_mac.c"],
    "CVE-2026-142870": ["fs/ntfs3/xattr.c"],
    "CVE-2026-142901": ["drivers/hid/hid-logitech-hidpp.c"],
    "CVE-2026-142907": ["net/bluetooth/l2cap_core.c"],
    "CVE-2026-142910": ["sound/core/pcm_native.c"],
    "CVE-2026-142913": ["sound/core/pcm_native.c"],
    "CVE-2026-142918": ["drivers/gpu/drm/msm/adreno/a6xx_gpu.c"],
    "CVE-2026-142924": ["drivers/infiniband/sw/siw/siw_main.c"],
    "CVE-2026-142930": ["drivers/net/wireless/ath/ath12k/wifi7/dp_tx.c"],
}

# Seventh batch: the 100 advisories published between 2026-11-10 and 2026-12-03
# that the pinned scanner database reports for the same package.
SEVENTH_HEADER_REVIEW_FILES = {
    "CVE-2026-142965": ["drivers/usb/serial/io_edgeport.c"],
    "CVE-2026-142967": ["drivers/usb/serial/io_edgeport.c"],
    "CVE-2026-143002": ["drivers/misc/vmw_vmci/vmci_event.c"],
    "CVE-2026-143009": ["drivers/tty/vt/keyboard.c", "drivers/tty/vt/vt.c"],
    "CVE-2026-143036": ["fs/smb/client/connect.c"],
    "CVE-2026-143041": ["fs/smb/client/file.c"],
    "CVE-2026-143042": ["fs/smb/client/smb2pdu.c"],
    "CVE-2026-143044": ["fs/smb/client/smb2pdu.c"],
    "CVE-2026-143047": ["fs/smb/client/sess.c"],
    "CVE-2026-143060": [
        "fs/smb/server/mgmt/user_config.h",
        "fs/smb/server/smb2pdu.c",
        "fs/smb/server/smbacl.c",
        "fs/smb/server/smbacl.h",
        "fs/smb/server/tests/smbacl_kunit.c",
    ],
    "CVE-2026-143061": ["net/mac80211/ieee80211_i.h", "net/mac80211/ocb.c"],
    "CVE-2026-143062": ["net/mac80211/ibss.c", "net/mac80211/ieee80211_i.h"],
    "CVE-2026-143063": ["net/mac80211/mlme.c"],
    "CVE-2026-143066": ["net/mac80211/ibss.c"],
    "CVE-2026-143067": ["net/mac80211/tx.c"],
    "CVE-2026-143068": ["net/mac80211/link.c"],
    "CVE-2026-143069": ["net/mac80211/link.c"],
    "CVE-2026-143070": ["net/wireless/util.c"],
    "CVE-2026-143082": ["net/sctp/stream.c", "net/sctp/stream_interleave.c"],
    "CVE-2026-143083": ["net/sctp/sm_statefuns.c"],
    "CVE-2026-143089": ["drivers/xen/pvcalls-back.c"],
    "CVE-2026-143090": ["drivers/xen/pvcalls-back.c"],
    "CVE-2026-143093": ["arch/x86/kernel/ldt.c"],
    "CVE-2026-143099": ["net/sunrpc/xprtsock.c"],
    "CVE-2026-143107": ["fs/proc/proc_sysctl.c"],
    "CVE-2026-143108": ["fs/adfs/dir_fplus.c"],
    "CVE-2026-143109": ["fs/dcache.c", "include/linux/fs/super_types.h"],
    "CVE-2026-143112": ["crypto/essiv.c"],
    "CVE-2026-143113": ["drivers/crypto/caam/caampkc.c"],
    "CVE-2026-143122": ["kernel/events/core.c"],
    "CVE-2026-143128": ["include/net/net_namespace.h", "net/core/dev.c"],
    "CVE-2026-143136": [
        "include/net/gro.h",
        "net/core/gro.c",
        "net/ipv4/esp4_offload.c",
        "net/ipv4/udp_offload.c",
        "net/ipv6/esp6_offload.c",
    ],
    "CVE-2026-143137": ["include/net/gro.h", "net/core/gro.c"],
    "CVE-2026-143138": ["net/core/gro.c"],
    "CVE-2026-143142": ["net/netfilter/ipvs/ip_vs_core.c"],
    "CVE-2026-143147": ["net/ipv4/ip_output.c"],
    "CVE-2026-143148": ["net/mptcp/options.c"],
    "CVE-2026-143149": ["net/ipv6/seg6_iptunnel.c", "net/ipv6/seg6_local.c"],
    "CVE-2026-143150": ["net/ipv4/inet_connection_sock.c"],
    "CVE-2026-143151": ["include/net/tcp_ao.h", "net/ipv4/tcp.c"],
    "CVE-2026-143152": ["net/ipv4/tcp_input.c", "net/ipv4/tcp_ipv4.c"],
    "CVE-2026-143158": ["net/bridge/br_arp_nd_proxy.c"],
    "CVE-2026-143159": ["net/smc/af_smc.c", "net/smc/smc_core.c", "net/smc/smc_core.h"],
    "CVE-2026-143160": [
        "net/smc/af_smc.c",
        "net/smc/smc.h",
        "net/smc/smc_close.c",
        "net/smc/smc_core.c",
        "net/smc/smc_diag.c",
    ],
    "CVE-2026-143161": ["net/rds/rdma.c"],
    "CVE-2026-143165": ["include/net/dst_metadata.h"],
    "CVE-2026-143173": ["fs/aio.c"],
    "CVE-2026-143188": ["include/net/tls.h", "net/tls/tls_sw.c"],
    "CVE-2026-143197": ["drivers/net/tun.c"],
    "CVE-2026-143198": ["drivers/net/ethernet/amazon/ena/ena_netdev.c"],
    "CVE-2026-143201": ["net/core/gro.c"],
    "CVE-2026-143202": ["net/ipv4/udp.c", "net/ipv6/udp.c"],
    "CVE-2026-143203": ["net/core/sock_reuseport.c"],
    "CVE-2026-143205": ["net/ipv4/fou_core.c"],
    "CVE-2026-143207": [
        "drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec.c",
        "drivers/net/ethernet/mellanox/mlx5/core/en_accel/ipsec_fs.c",
        "drivers/net/ethernet/mellanox/mlx5/core/eswitch.h",
        "drivers/net/ethernet/mellanox/mlx5/core/eswitch_offloads.c",
    ],
    "CVE-2026-143210": ["net/core/skbuff.c"],
    "CVE-2026-143216": ["net/mac80211/rx.c"],
    "CVE-2026-143217": ["drivers/net/ipvlan/ipvlan_core.c"],
    "CVE-2026-143219": ["include/net/sock.h"],
    "CVE-2026-143222": ["net/unix/garbage.c"],
    "CVE-2026-143228": ["drivers/net/ethernet/intel/i40e/i40e_xsk.c"],
    "CVE-2026-143232": ["drivers/net/ethernet/intel/i40e/i40e_xsk.c"],
    "CVE-2026-143234": ["net/core/skbuff.c"],
    "CVE-2026-143235": ["drivers/block/ublk_drv.c"],
    "CVE-2026-143240": [
        "Documentation/networking/net_cachelines/tcp_sock.rst",
        "include/linux/tcp.h",
        "net/ipv4/tcp.c",
        "net/ipv4/tcp_input.c",
    ],
    "CVE-2026-143242": ["fs/btrfs/zoned.c"],
    "CVE-2026-143253": ["net/ipv6/exthdrs_core.c", "net/ipv6/icmp.c", "net/ipv6/mip6.c"],
    "CVE-2026-143254": ["net/ipv6/calipso.c", "net/ipv6/exthdrs.c"],
    "CVE-2026-143256": [
        "drivers/net/ethernet/mellanox/mlx5/core/ipoib/ipoib.h",
        "drivers/net/ethernet/mellanox/mlx5/core/ipoib/ipoib_vlan.c",
    ],
    "CVE-2026-143262": ["net/ipv6/tcp_ipv6.c"],
    "CVE-2026-143267": ["net/bridge/netfilter/nf_conntrack_bridge.c"],
    "CVE-2026-143270": ["net/bridge/br_if.c"],
    "CVE-2026-143272": ["net/ipv6/ip6mr.c"],
    "CVE-2026-143273": ["drivers/net/ethernet/realtek/8139cp.c"],
    "CVE-2026-143276": ["include/linux/tcp.h", "net/ipv6/tcp_ipv6.c"],
    "CVE-2026-143277": ["net/ipv4/route.c"],
    "CVE-2026-143284": ["drivers/nvme/target/tcp.c"],
    "CVE-2026-143285": ["drivers/nvme/target/rdma.c"],
    "CVE-2026-143287": ["drivers/nvme/target/tcp.c"],
    "CVE-2026-143290": ["drivers/net/ethernet/mediatek/mtk_ppe.c"],
    "CVE-2026-143292": ["net/ipv4/tcp_ipv4.c"],
    "CVE-2026-143300": ["drivers/vhost/scsi.c"],
    "CVE-2026-143302": ["drivers/vhost/scsi.c"],
    "CVE-2026-143309": ["net/bluetooth/hci_core.c"],
    "CVE-2026-143311": ["net/bluetooth/smp.c"],
    "CVE-2026-143314": ["net/bluetooth/hci_sync.c"],
    "CVE-2026-143315": ["net/bluetooth/hci_sync.c"],
    "CVE-2026-143332": ["drivers/vdpa/vdpa.c"],
    "CVE-2026-143344": ["drivers/net/ethernet/stmicro/stmmac/stmmac_main.c"],
    "CVE-2026-143345": [
        "drivers/net/ethernet/stmicro/stmmac/enh_desc.c",
        "drivers/net/ethernet/stmicro/stmmac/norm_desc.c",
        "drivers/net/ethernet/stmicro/stmmac/stmmac_main.c",
    ],
    "CVE-2026-143346": ["drivers/net/ethernet/stmicro/stmmac/stmmac_main.c"],
    "CVE-2026-143354": ["net/core/lwt_bpf.c"],
    "CVE-2026-143355": ["net/core/lwt_bpf.c"],
    "CVE-2026-143356": ["net/core/filter.c"],
    "CVE-2026-143359": ["net/core/filter.c"],
    "CVE-2026-143365": ["kernel/bpf/stackmap.c"],
    "CVE-2026-143382": ["net/ipv6/seg6_local.c"],
    "CVE-2026-143399": ["fs/udf/super.c"],
    "CVE-2026-143400": ["drivers/net/virtio_net.c"],
    "CVE-2026-99286": ["drivers/net/xen-netback/xenbus.c"],
}


def validate_new_header_review(review, policy, inventories):
    """Fail closed if the exact reviewed CNA batch or package boundary drifts."""
    batches = review["review_batches"]
    headers.need(len(batches) == 13, "Unexpected header review batch count")
    headers.need(set(review["records"]) == set(policy["cve_ids"]),
                 "Header review records differ from finite policy")
    reviewed = [(batches[0], NEW_HEADER_REVIEW_FILES, 264),
                (batches[1], HEADER_REVIEW_EXTENSION_FILES, 8)]
    for batch, expected_files, patch_count in reviewed:
        validate_header_batch(review, batch, expected_files, patch_count, policy, inventories)
    headers.need(batches[1]["finding_ids"] == sorted(HEADER_REVIEW_EXTENSION_FILES)
                 and batches[1]["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64",
                 "Extension review batch is not bound to its hosted evidence")
    nofix = batches[2]
    headers.need(nofix["finding_count"] == 106
                 and len(nofix["finding_ids"]) == 106
                 and nofix["finding_ids"] == sorted(set(nofix["finding_ids"]))
                 and not set(nofix["finding_ids"]) & set(batches[0]["finding_ids"])
                 and not set(nofix["finding_ids"]) & set(batches[1]["finding_ids"])
                 and nofix["severity_counts"] == {"CRITICAL": 10, "HIGH": 96}
                 and nofix["referenced_stable_patch_count"] == 720
                 and nofix["exported_uapi_patch_hits"] == []
                 and nofix["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64",
                 "Unfixed kernel advisory review batch changed")
    validate_header_batch(review, nofix,
                          {cve: review["records"][cve]["files"]
                           for cve in nofix["finding_ids"]}, 720, policy, inventories)
    extension = batches[3]
    headers.need(extension["finding_count"] == 155
                 and len(extension["finding_ids"]) == 155
                 and extension["finding_ids"] == sorted(set(extension["finding_ids"]))
                 and not set(extension["finding_ids"]) & set(nofix["finding_ids"])
                 and not set(extension["finding_ids"]) & set(batches[0]["finding_ids"])
                 and not set(extension["finding_ids"]) & set(batches[1]["finding_ids"])
                 and extension["severity_counts"] == {"CRITICAL": 13, "HIGH": 142}
                 and extension["referenced_stable_patch_count"] == 973
                 and extension["exported_uapi_patch_hits"] == []
                 and extension["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64",
                 "Unfixed kernel advisory extension review batch changed")
    validate_header_batch(review, extension,
                          {cve: review["records"][cve]["files"]
                           for cve in extension["finding_ids"]}, 973, policy, inventories)
    unfixed = batches[4]
    headers.need(unfixed["finding_count"] == 42
                 and len(unfixed["finding_ids"]) == 42
                 and unfixed["finding_ids"] == sorted(set(unfixed["finding_ids"]))
                 and not set(unfixed["finding_ids"]) & set(extension["finding_ids"])
                 and not set(unfixed["finding_ids"]) & set(nofix["finding_ids"])
                 and not set(unfixed["finding_ids"]) & set(batches[0]["finding_ids"])
                 and not set(unfixed["finding_ids"]) & set(batches[1]["finding_ids"])
                 and unfixed["severity_counts"] == {"CRITICAL": 4, "HIGH": 38}
                 and unfixed["referenced_stable_patch_count"] == 290
                 and unfixed["exported_uapi_patch_hits"] == []
                 and unfixed["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64",
                 "Unfixed kernel advisory review batch changed")
    headers.need(set(unfixed["finding_ids"]) == set(UNFIXED_HEADER_REVIEW_FILES),
                 "Unfixed kernel advisory extension review batch changed")
    validate_header_batch(review, unfixed, UNFIXED_HEADER_REVIEW_FILES, 290, policy, inventories)

    sixth = batches[5]
    headers.need(sixth["finding_count"] == 13
                 and len(sixth["finding_ids"]) == 13
                 and sixth["finding_ids"] == sorted(set(sixth["finding_ids"]))
                 and not set(sixth["finding_ids"]) & set(unfixed["finding_ids"])
                 and not set(sixth["finding_ids"]) & set(extension["finding_ids"])
                 and not set(sixth["finding_ids"]) & set(nofix["finding_ids"])
                 and not set(sixth["finding_ids"]) & set(batches[1]["finding_ids"])
                 and not set(sixth["finding_ids"]) & set(batches[0]["finding_ids"])
                 and sixth["severity_counts"] == {"HIGH": 13}
                 and sixth["referenced_stable_patch_count"] == 74
                 and sixth["exported_uapi_patch_hits"] == []
                 and sixth["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and sixth["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64",
                 "Thirteen-advisory review batch changed")
    headers.need(set(sixth["finding_ids"]) == set(SIXTH_HEADER_REVIEW_FILES),
                 "Thirteen-advisory review batch changed")
    # Compare against the frozen path map, not the record with itself, so an
    # extra unreviewed affected path cannot pass by matching its own record.
    validate_header_batch(review, sixth, SIXTH_HEADER_REVIEW_FILES, 74, policy, inventories)

    seventh = batches[6]
    headers.need(seventh["finding_count"] == 100
                 and len(seventh["finding_ids"]) == 100
                 and seventh["finding_ids"] == sorted(set(seventh["finding_ids"]))
                 and not set(seventh["finding_ids"]) & set(sixth["finding_ids"])
                 and not set(seventh["finding_ids"]) & set(unfixed["finding_ids"])
                 and not set(seventh["finding_ids"]) & set(extension["finding_ids"])
                 and not set(seventh["finding_ids"]) & set(nofix["finding_ids"])
                 and not set(seventh["finding_ids"]) & set(batches[1]["finding_ids"])
                 and not set(seventh["finding_ids"]) & set(batches[0]["finding_ids"])
                 and seventh["severity_counts"] == {"CRITICAL": 9, "HIGH": 91}
                 and seventh["referenced_stable_patch_count"] == 599
                 and seventh["exported_uapi_patch_hits"] == []
                 and seventh["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and seventh["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64",
                 "Hundred-advisory review batch changed")
    headers.need(set(seventh["finding_ids"]) == set(SEVENTH_HEADER_REVIEW_FILES),
                 "Hundred-advisory review batch changed")
    validate_header_batch(review, seventh, SEVENTH_HEADER_REVIEW_FILES, 599, policy,
                          inventories)

    eighth = batches[7]
    headers.need(eighth["finding_count"] == 80
                 and len(eighth["finding_ids"]) == 80
                 and eighth["finding_ids"] == sorted(set(eighth["finding_ids"]))
                 and eighth["severity_counts"] == {"CRITICAL": 2, "HIGH": 78}
                 and eighth["referenced_stable_patch_count"] == 411
                 and eighth["exported_uapi_patch_hits"] == []
                 and eighth["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and eighth["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64",
                 "Eighty-advisory review batch changed")
    headers.need(set(eighth["finding_ids"]) == set(EIGHTH_HEADER_REVIEW_FILES),
                 "Eighty-advisory review batch changed")
    validate_header_batch(review, eighth, EIGHTH_HEADER_REVIEW_FILES, 411, policy,
                          inventories)

    ninth = batches[8]
    headers.need(ninth["finding_count"] == 5
                 and len(ninth["finding_ids"]) == 5
                 and ninth["finding_ids"] == sorted(set(ninth["finding_ids"]))
                 and ninth["severity_counts"] == {"CRITICAL": 1, "HIGH": 4}
                 and ninth["referenced_stable_patch_count"] == 30
                 and ninth["exported_uapi_patch_hits"] == []
                 and ninth["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and ninth["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64"
                 and not set(ninth["finding_ids"]) & set(eighth["finding_ids"]),
                 "Xen advisory review batch changed")
    headers.need(set(ninth["finding_ids"]) == set(NINTH_HEADER_REVIEW_FILES),
                 "Xen advisory review batch changed")
    validate_header_batch(review, ninth, NINTH_HEADER_REVIEW_FILES, 30, policy, inventories)

    tenth = batches[9]
    headers.need(tenth["finding_count"] == 48
                 and len(tenth["finding_ids"]) == 48
                 and tenth["finding_ids"] == sorted(set(tenth["finding_ids"]))
                 and tenth["severity_counts"] == {"CRITICAL": 1, "HIGH": 47}
                 and tenth["referenced_stable_patch_count"] == 232
                 and tenth["exported_uapi_patch_hits"] == []
                 and tenth["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and tenth["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64"
                 and not set(tenth["finding_ids"]) & set(ninth["finding_ids"]),
                 "Kernel advisory review batch changed")
    headers.need(set(tenth["finding_ids"]) == set(TENTH_HEADER_REVIEW_FILES),
                 "Kernel advisory review batch changed")
    validate_header_batch(review, tenth, TENTH_HEADER_REVIEW_FILES, 232, policy, inventories)

    eleventh = batches[10]
    headers.need(eleventh["finding_count"] == 6
                 and len(eleventh["finding_ids"]) == 6
                 and eleventh["finding_ids"] == sorted(set(eleventh["finding_ids"]))
                 and eleventh["severity_counts"] == {"HIGH": 6}
                 and eleventh["referenced_stable_patch_count"] == 34
                 and eleventh["exported_uapi_patch_hits"] == []
                 and eleventh["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and eleventh["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64"
                 and not set(eleventh["finding_ids"]) & set(tenth["finding_ids"]),
                 "Refreshed-database advisory review batch changed")
    headers.need(set(eleventh["finding_ids"]) == set(ELEVENTH_HEADER_REVIEW_FILES),
                 "Refreshed-database advisory review batch changed")
    validate_header_batch(review, eleventh, ELEVENTH_HEADER_REVIEW_FILES, 34, policy,
                          inventories)

    twelfth = batches[11]
    headers.need(twelfth["finding_count"] == 44
                 and len(twelfth["finding_ids"]) == 44
                 and twelfth["finding_ids"] == sorted(set(twelfth["finding_ids"]))
                 and twelfth["severity_counts"] == {"CRITICAL": 4, "HIGH": 40}
                 and twelfth["referenced_stable_patch_count"] == 216
                 and twelfth["exported_uapi_patch_hits"] == []
                 and twelfth["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and twelfth["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64"
                 and not set(twelfth["finding_ids"]) & set(eleventh["finding_ids"]),
                 "Refreshed-database advisory review batch changed")
    headers.need(set(twelfth["finding_ids"]) == set(TWELFTH_HEADER_REVIEW_FILES),
                 "Refreshed-database advisory review batch changed")
    validate_header_batch(review, twelfth, TWELFTH_HEADER_REVIEW_FILES, 216, policy,
                          inventories)

    thirteenth = batches[12]
    headers.need(thirteenth["finding_count"] == 32
                 and len(thirteenth["finding_ids"]) == 32
                 and thirteenth["finding_ids"] == sorted(set(thirteenth["finding_ids"]))
                 and thirteenth["severity_counts"] == {"HIGH": 32}
                 and thirteenth["referenced_stable_patch_count"] == 144
                 and thirteenth["exported_uapi_patch_hits"] == []
                 and thirteenth["gate_artifacts"]["amd64"]["artifact"] == "oci-source-evidence-amd64"
                 and thirteenth["gate_artifacts"]["arm64"]["artifact"] == "oci-source-evidence-arm64"
                 and not set(thirteenth["finding_ids"]) & set(twelfth["finding_ids"]),
                 "Refreshed-database advisory review batch changed")
    headers.need(set(thirteenth["finding_ids"]) == set(THIRTEENTH_HEADER_REVIEW_FILES),
                 "Refreshed-database advisory review batch changed")
    validate_header_batch(review, thirteenth, THIRTEENTH_HEADER_REVIEW_FILES, 144, policy,
                          inventories)
    headers.need(len({cve for unit in (review["base_review"], *batches)
                      for cve in unit["finding_ids"]}) == len(policy["cve_ids"]),
                 "Review units overlap or miss a policy finding")

    revalidation = policy["input_revalidation"]
    # The refreshed scanner database added 32 kernel advisories with no published fix;
    # the finite policy grew by those 32 and no exported header changed.
    headers.need(revalidation["finite_cve_count_unchanged"] == len(policy["cve_ids"]) == 1063,
                 "Finite CVE counter differs from the reviewed disposition list")
    headers.need(revalidation["new_findings_count"] == thirteenth["finding_count"]
                 and revalidation["new_dispositions"] == thirteenth["finding_ids"],
                 "Input revalidation does not describe the reviewed batch")
    headers.need(revalidation["original_cna_evidence_sha256"] == ORIGINAL_CNA_EVIDENCE_SHA256,
                 "Original CNA evidence binding was overwritten")
    headers.need(revalidation["exported_header_diff_sha256"] == EXPORTED_HEADER_DIFF_SHA256
                 and revalidation["changed_headers"] == [],
                 "Historical exported-header revalidation was overwritten")
    for arch in ("amd64", "arm64"):
        locked = {item["path"]: item for item in json.loads(
            (build.INPUTS / f"linux-libc-dev-files-{arch}.json").read_text())}
        for header in revalidation["changed_headers"]:
            if arch not in header.get("architectures", ("amd64", "arm64")):
                continue
            entry = locked[header["path"]]
            headers.need((entry["sha256"], entry["size"])
                         == (header["after_sha256"], header["after_bytes"]),
                         "Historical header revalidation does not match the locked inventory")


def validate_header_batch(review, batch, expected_files, patch_count, policy, inventories):
    """Apply one batch's exact CNA, patch and package-inventory invariants."""
    headers.need(batch["finding_ids"] == sorted(expected_files),
                 "Unexpected header review CVE set")
    headers.need(batch["referenced_stable_patch_count"] == patch_count
                 and batch["exported_uapi_patch_hits"] == [],
                 "Referenced stable patch review changed")
    for arch in ("amd64", "arm64"):
        package = policy["packages"][arch]
        bound = batch["package_bindings"][arch]
        headers.need(bound["version"] == package["version"]
                     and bound["sha256"] == package["sha256"]
                     and bound["files_sha256"] == package["files_sha256"]
                     and bound["archive_inventory_sha256"] == package["archive_inventory_sha256"],
                     "Header review package binding changed")
        for cve, expected_paths in expected_files.items():
            record = review["records"][cve]
            headers.need(record["files"] == expected_paths,
                         "Unknown or changed Linux CNA affected path")
            for source_path in record["files"]:
                headers.need("/uapi/" not in f"/{source_path}/"
                             and not source_path.startswith("include/uapi/"),
                             "Linux CNA affected path intersects exported UAPI")
                headers.need(not source_path.startswith("arch/") or "/include/uapi/" not in source_path,
                             "Linux CNA affected path intersects architecture UAPI")
                headers.need(source_path not in inventories[arch],
                             "Linux CNA affected source path is in exported package inventory")
            headers.need(record["provider"] == "Linux"
                         and record["state"] == "PUBLISHED"
                         and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is not None
                         and record["url"] == (
                             "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/"
                             + cve.rsplit("-", 1)[1][:-3] + "xxx/" + cve + ".json"),
                         "Missing or unknown Linux CNA source binding")
            headers.need(record["references"] and record["patches"],
                         "Linux CNA stable patch provenance is missing")
            reference_commits = {
                match.group(1) for reference in record["references"]
                if (match := re.fullmatch(r"https://git\.kernel\.org/stable/c/([0-9a-f]{40})", reference))
            }
            patch_commits = {
                match.group(1) for patch_entry in record["patches"]
                if (match := re.fullmatch(
                    r"https://github\.com/gregkh/linux/commit/([0-9a-f]{40})\.patch", patch_entry["url"]))
            }
            headers.need(reference_commits == patch_commits,
                         "Referenced stable patch set is incomplete or unknown")
            for patch_entry in record["patches"]:
                paths = patch_entry["paths"]
                headers.need(isinstance(paths, list) and paths,
                             "Referenced stable patch has no enumerated source path")
                headers.need(len(paths) == len(set(paths)),
                             "Referenced stable patch repeats an enumerated source path")
                for source_path in paths:
                    headers.normal_path(source_path)
                headers.need(re.fullmatch(r"[0-9a-f]{64}", patch_entry["sha256"]) is not None
                             and patch_entry["url"].startswith("https://github.com/gregkh/linux/commit/")
                             and patch_entry["url"].endswith(".patch")
                             and all("/uapi/" not in f"/{p}/" for p in paths),
                             "Unknown or UAPI-changing referenced stable patch")


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.target = self.root / "artifact"
        self.payload = b"exact reviewed bytes"
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.url = "https://example.invalid/locked-package.deb"

    def http_error(self, code):
        return urllib.error.HTTPError(self.url, code, "fixture", {}, io.BytesIO(b"error"))

    def test_transient_http_recovers_without_partial_target(self):
        errors = [self.http_error(502), self.http_error(503)]
        def response(*args, **kwargs):
            self.assertFalse(self.target.exists())
            if errors:
                raise errors.pop(0)
            return io.BytesIO(self.payload)
        with patch.object(build.urllib.request, "urlopen", side_effect=response) as fetch, \
                patch.object(build.time, "sleep") as sleep:
            build.download(self.url, self.target, self.sha, len(self.payload))
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [2, 4])
        self.assertEqual(self.target.read_bytes(), self.payload)
        self.assertEqual(list(self.root.iterdir()), [self.target])

    def test_transient_http_exhausts_exactly_five_attempts(self):
        with patch.object(build.urllib.request, "urlopen", \
                          side_effect=[self.http_error(503) for _ in range(5)]) as fetch, \
                patch.object(build.time, "sleep") as sleep:
            with self.assertRaises(urllib.error.HTTPError):
                build.download(self.url, self.target, self.sha, len(self.payload))
        self.assertEqual(fetch.call_count, 5)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [2, 4, 8, 16])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_custom_retry_schedule_is_honored(self):
        with patch.object(build.urllib.request, "urlopen",
                          side_effect=[self.http_error(503), self.http_error(502),
                                       self.http_error(503)]) as fetch, \
                patch.object(build.time, "sleep") as sleep:
            with self.assertRaises(urllib.error.HTTPError):
                build.download(self.url, self.target, self.sha, len(self.payload),
                               delays=(1, 2, None))
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2])

    def test_invalid_retry_schedule_is_refused(self):
        for delays in ((), (2, 4), (2, None, 4), (2, "4", None)):
            with self.subTest(delays=delays), self.assertRaisesRegex(ValueError, "retry schedule"):
                build.download(self.url, self.target, self.sha, len(self.payload),
                               delays=delays)

    def test_permanent_http_and_transport_errors_are_not_retried(self):
        for error in [self.http_error(code) for code in (400, 401, 403, 404, 429)] + [
                urllib.error.URLError("certificate verify failed")]:
            with self.subTest(error=error), \
                    patch.object(build.urllib.request, "urlopen", side_effect=error) as fetch, \
                    patch.object(build.time, "sleep") as sleep:
                with self.assertRaises(urllib.error.URLError):
                    build.download(self.url, self.target, self.sha, len(self.payload))
                fetch.assert_called_once()
                sleep.assert_not_called()
                self.assertEqual(list(self.root.iterdir()), [])

    def test_untrusted_bytes_never_publish_or_retry(self):
        cases = [(b"wrong", len(self.payload)), (self.payload + b"x", len(self.payload)),
                 (self.payload[:-1] + b"!", len(self.payload)),
                 (self.payload, len(self.payload) + 1)]
        for payload, size in cases:
            with self.subTest(payload=payload, size=size), \
                    patch.object(build.urllib.request, "urlopen", return_value=io.BytesIO(payload)) as fetch, \
                    patch.object(build.time, "sleep") as sleep:
                with self.assertRaisesRegex(ValueError, "Download (identity mismatch|exceeds bound)"):
                    build.download(self.url, self.target, self.sha, size)
                fetch.assert_called_once()
                sleep.assert_not_called()
                self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_destination_is_never_overwritten(self):
        self.target.write_bytes(b"preserved")
        with patch.object(build.urllib.request, "urlopen", return_value=io.BytesIO(self.payload)), \
                patch.object(build.time, "sleep") as sleep:
            with self.assertRaises(FileExistsError):
                build.download(self.url, self.target, self.sha, len(self.payload))
        self.assertEqual(self.target.read_bytes(), b"preserved")
        self.assertEqual(list(self.root.iterdir()), [self.target])
        sleep.assert_not_called()

    def test_transport_reset_is_retried_then_reported_as_an_outage(self):
        reset = ConnectionResetError(54, "Connection reset by peer")
        with patch.object(build.urllib.request, "urlopen", side_effect=reset) as fetch, \
                patch.object(build.time, "sleep") as sleep:
            with self.assertRaises(urllib.error.URLError) as raised:
                build.download(self.url, self.target, self.sha, len(self.payload),
                               delays=(1, None))
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual([call.args for call in sleep.call_args_list], [(1,)])
        self.assertIs(raised.exception.reason, reset)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_partial_stream_error_removes_temporary_bytes(self):
        class Interrupted(io.BytesIO):
            def read(inner, size=-1):
                if inner.tell():
                    raise urllib.error.URLError("connection reset")
                return super().read(3)
        with patch.object(build.urllib.request, "urlopen", return_value=Interrupted(self.payload)), \
                patch.object(build.time, "sleep") as sleep:
            with self.assertRaises(urllib.error.URLError):
                build.download(self.url, self.target, self.sha, len(self.payload))
        self.assertEqual(list(self.root.iterdir()), [])
        sleep.assert_not_called()

    def test_non_https_refused_before_network(self):
        with patch.object(build.urllib.request, "urlopen") as fetch:
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                build.download("http://example.invalid/package", self.target, self.sha)
        fetch.assert_not_called()


class NativePackageDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def inputs(self, arch="amd64"):
        spec = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
        item = spec["packages"][0]
        return spec, item, self.root / Path(item["filename"]).name

    def failure(self, code):
        return urllib.error.HTTPError("https://snapshot.ubuntu.com/", code,
                                      "fixture", {}, io.BytesIO(b"error"))

    def test_exhausted_snapshot_uses_the_hash_verified_archive(self):
        for arch in ("amd64", "arm64"):
            for status in (500, 502, 503, 504):
                with self.subTest(arch=arch, status=status):
                    spec, item, target = self.inputs(arch)
                    with patch.object(build, "download",
                                      side_effect=[self.failure(status), None]) as fetch, \
                            patch("builtins.print") as output:
                        build.download_native_package(spec, item, target)
                    snapshot, archive = fetch.call_args_list
                    self.assertEqual(snapshot.args, (spec["base_url"] + item["filename"],
                                                     target, item["sha256"], item["size"]))
                    self.assertEqual(archive.args,
                                     (build.NATIVE_PACKAGE_ARCHIVES[arch] + item["filename"],
                                      target, item["sha256"], item["size"]))
                    self.assertEqual(archive.kwargs["delays"], build.NATIVE_ARCHIVE_DELAYS)
                    self.assertTrue(any("official archive" in str(call.args[0])
                                        for call in output.call_args_list))

    def test_unreachable_snapshot_uses_the_hash_verified_archive(self):
        for reason in ("connection refused", "Name or service not known",
                       "Connection reset by peer"):
            with self.subTest(reason=reason):
                spec, item, target = self.inputs()
                with patch.object(build, "download",
                                  side_effect=[urllib.error.URLError(reason), None]) as fetch, \
                        patch("builtins.print") as output:
                    build.download_native_package(spec, item, target)
                snapshot, archive = fetch.call_args_list
                self.assertEqual(snapshot.args[0], spec["base_url"] + item["filename"])
                self.assertEqual(archive.args[0],
                                 build.NATIVE_PACKAGE_ARCHIVES["amd64"] + item["filename"])
                self.assertEqual(archive.args[2:], (item["sha256"], item["size"]))
                self.assertTrue(any("official archive" in str(call.args[0])
                                    for call in output.call_args_list))

    def test_superseded_pin_missing_from_the_archive_keeps_the_snapshot_error(self):
        spec, item, target = self.inputs()
        with patch.object(build, "download",
                          side_effect=[self.failure(503), self.failure(404)]) as fetch, \
                patch("builtins.print") as output:
            with self.assertRaises(urllib.error.HTTPError) as raised:
                build.download_native_package(spec, item, target)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(raised.exception.code, 503)
        self.assertTrue(any("no longer carries" in str(call.args[0])
                            for call in output.call_args_list))

    def test_archive_transient_failure_is_final(self):
        spec, item, target = self.inputs()
        with patch.object(build, "download",
                          side_effect=[self.failure(503), self.failure(502)]) as fetch:
            with self.assertRaises(urllib.error.HTTPError):
                build.download_native_package(spec, item, target)
        self.assertEqual(fetch.call_count, 2)

    def test_fallback_preference_is_not_sticky(self):
        spec, _, _ = self.inputs()
        first, second = spec["packages"][:2]
        targets = [self.root / Path(item["filename"]).name for item in (first, second)]
        with patch.object(build, "download", side_effect=[self.failure(503), None, None]) as fetch:
            build.download_native_package(spec, first, targets[0])
            build.download_native_package(spec, second, targets[1])
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [
            spec["base_url"] + first["filename"],
            build.NATIVE_PACKAGE_ARCHIVES["amd64"] + first["filename"],
            spec["base_url"] + second["filename"],
        ])

    def test_available_snapshot_is_the_only_origin(self):
        spec, item, target = self.inputs()
        with patch.object(build, "download") as fetch:
            self.assertIsNone(build.download_native_package(spec, item, target))
        fetch.assert_called_once()
        self.assertEqual(fetch.call_args.args, (spec["base_url"] + item["filename"], target,
                                               item["sha256"], item["size"]))
        self.assertTrue(callable(fetch.call_args.kwargs["opener"]))
        self.assertEqual(fetch.call_args.kwargs["delays"], build.NATIVE_DOWNLOAD_DELAYS)

    def test_security_identity_and_permanent_errors_never_switch_origins(self):
        errors = [self.failure(code) for code in (401, 403, 404, 429)] + [
            urllib.error.URLError("certificate verify failed"),
            ValueError("Download identity mismatch"), ValueError("Download exceeds bound"),
            OSError("cannot write"),
        ]
        spec, item, target = self.inputs()
        for error in errors:
            with self.subTest(error=error), patch.object(build, "download", side_effect=error) as fetch:
                with self.assertRaises(type(error)):
                    build.download_native_package(spec, item, target)
                fetch.assert_called_once()

    def test_invalid_origins_and_metadata_are_rejected_before_network(self):
        spec, item, target = self.inputs()
        cases = [dict(spec, base_url="https://example.invalid/ubuntu/"),
                 dict(spec, base_url=spec["base_url"].replace("://", "://user:password@")),
                 dict(spec, base_url=spec["base_url"].replace(".com/", ".com:443/")),
                 dict(spec, snapshot="different-snapshot"), dict(spec, architecture="s390x"),
                 dict(spec, distribution="ubuntu:25.10")]
        for value in cases:
            with self.subTest(spec=value), patch.object(build, "download") as fetch:
                with self.assertRaisesRegex(ValueError, "origin"):
                    build.download_native_package(value, item, target)
                fetch.assert_not_called()

    def test_invalid_paths_are_rejected_before_network(self):
        spec, item, target = self.inputs()
        for path in ("https://other.invalid/pkg.deb", "pool/../pkg.deb", "pool//pkg.deb",
                     "pool/pkg.deb?query", "pool/pkg.deb#fragment", "pool/%2e%2e/pkg.deb"):
            with self.subTest(path=path), patch.object(build, "download") as fetch:
                with self.assertRaisesRegex(ValueError, "path"):
                    build.download_native_package(spec, dict(item, filename=path), target)
                fetch.assert_not_called()

    def test_integrity_failure_is_final(self):
        spec, item, target = self.inputs()
        with patch.object(build, "download",
                          side_effect=ValueError("Download identity mismatch")) as fetch:
            with self.assertRaisesRegex(ValueError, "identity mismatch"):
                build.download_native_package(spec, item, target)
        fetch.assert_called_once()

    def test_diagnostics_include_basename_without_urls(self):
        spec, item, target = self.inputs()
        with patch.object(build, "download", side_effect=self.failure(503)), \
                patch("builtins.print") as output:
            with self.assertRaises(urllib.error.HTTPError):
                build.download_native_package(spec, item, target)
        messages = [call.args[0] for call in output.call_args_list]
        self.assertTrue(all(target.name in message for message in messages))
        self.assertTrue(all("https://" not in message and str(self.root) not in message
                            for message in messages))

    def test_native_download_uses_strict_redirect_handler(self):
        spec, item, target = self.inputs()
        with patch.object(build.urllib.request, "build_opener") as factory, \
                patch.object(build, "download") as fetch:
            build.download_native_package(spec, item, target)
        factory.assert_called_once()
        self.assertIsInstance(factory.call_args.args[0], build.NativeArchiveRedirect)
        self.assertEqual(fetch.call_args.kwargs["opener"], factory.return_value.open)

    def test_native_redirect_allows_same_origin_https(self):
        url = "https://archive.ubuntu.com/ubuntu/pool/old.deb"
        target = "https://archive.ubuntu.com/ubuntu/pool/new.deb"
        request = build.NativeArchiveRedirect().redirect_request(
            build.urllib.request.Request(url), None, 302, "Found", {}, target)
        self.assertEqual(request.full_url, target)

    def test_native_redirect_rejects_downgrade_and_origin_changes(self):
        request = build.urllib.request.Request("https://archive.ubuntu.com/ubuntu/pool/package.deb")
        redirect = build.NativeArchiveRedirect()
        for target in ("http://archive.ubuntu.com/ubuntu/pool/package.deb",
                       "https://other.invalid/package.deb",
                       "https://archive.ubuntu.com:8443/package.deb",
                       "https://user:password@archive.ubuntu.com/package.deb"):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "HTTPS origin"):
                redirect.redirect_request(request, None, 302, "Found", {}, target)

    def read_os_release(self):
        original = Path.read_text
        def read_text(path, *args, **kwargs):
            if str(path) == "/etc/os-release":
                return 'ID=ubuntu\nVERSION_ID="24.04"\n'
            return original(path, *args, **kwargs)
        return patch.object(Path, "read_text", autospec=True, side_effect=read_text)

    def snapshot_failure(self):
        return urllib.error.HTTPError("https://snapshot.ubuntu.com/", 503, "fixture", {},
                                      io.BytesIO(b""))

    def install_native(self, name, fetch):
        """Run install_native up to apt with a package fetch fixture."""
        manifest = json.loads(build.MANIFEST.read_text())
        stage = self.root / name
        stage.mkdir()
        with self.read_os_release(), \
                patch.object(build, "download_native_package", side_effect=fetch), \
                patch.object(headers, "verify_archive", return_value={}), \
                patch.object(build.time, "sleep") as sleep, \
                patch.object(build, "run", side_effect=RuntimeError("stop before apt")):
            with self.assertRaises(Exception) as raised:
                build.install_native(stage, "amd64", manifest)
        return raised.exception, sleep

    def test_native_install_defers_a_transient_failure_until_after_the_rest(self):
        spec = json.loads((build.INPUTS / "native-amd64.json").read_text())
        first = spec["packages"][0]["name"]
        attempts = []
        def fetch(_spec, item, _target):
            attempts.append(item["name"])
            if item["name"] == first and attempts.count(first) == 1:
                raise self.snapshot_failure()
        error, sleep = self.install_native("deferred", fetch)
        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(attempts[0], first)
        self.assertEqual(attempts[-1], first)
        self.assertEqual(attempts.count(first), 2)
        self.assertEqual(sleep.call_args_list[0].args, (build.NATIVE_DEFER_DELAYS[0],))

    def test_native_install_retries_a_deferred_package_across_rounds(self):
        spec = json.loads((build.INPUTS / "native-amd64.json").read_text())
        first = spec["packages"][0]["name"]
        attempts = []
        def fetch(_spec, item, _target):
            if item["name"] != first:
                return
            attempts.append(item["name"])
            if len(attempts) < 4:
                raise self.snapshot_failure()
        error, sleep = self.install_native("rounds", fetch)
        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(len(attempts), 4)
        self.assertEqual([call.args for call in sleep.call_args_list],
                         [(pause,) for pause in build.NATIVE_DEFER_DELAYS[:3]])

    def test_native_install_stops_retrying_when_the_shared_budget_is_spent(self):
        spec = json.loads((build.INPUTS / "native-amd64.json").read_text())
        first = spec["packages"][0]["name"]
        attempts = []
        def fetch(_spec, item, _target):
            attempts.append(item["name"])
            if item["name"] == first:
                raise self.snapshot_failure()
        with patch.object(build, "NATIVE_RETRY_BUDGET", 0), patch("builtins.print"):
            error, sleep = self.install_native("budget", fetch)
        self.assertIsInstance(error, urllib.error.HTTPError)
        self.assertEqual(error.code, 503)
        self.assertEqual(attempts.count(first), 1)
        sleep.assert_not_called()

    def test_native_install_fails_immediately_on_a_tls_failure(self):
        spec = json.loads((build.INPUTS / "native-amd64.json").read_text())
        first = spec["packages"][0]["name"]
        attempts = []
        def fetch(_spec, item, _target):
            attempts.append(item["name"])
            if item["name"] == first:
                raise urllib.error.URLError(
                    ssl.SSLCertVerificationError(1, "certificate verify failed"))
        error, sleep = self.install_native("tls", fetch)
        self.assertIsInstance(error, urllib.error.URLError)
        self.assertEqual(attempts, [first])
        sleep.assert_not_called()

    def test_only_availability_failures_are_deferred(self):
        retryable = [self.failure(code) for code in (500, 502, 503, 504)] + [
            urllib.error.URLError("connection reset")]
        final = [self.failure(code) for code in (400, 401, 403, 404, 429)] + [
            urllib.error.URLError(ssl.SSLError("wrong version number")),
            urllib.error.URLError("certificate verify failed"),
            ValueError("Download identity mismatch")]
        for error in retryable:
            with self.subTest(error=error):
                self.assertTrue(build.retryable_native_error(error))
        for error in final:
            with self.subTest(error=error):
                self.assertFalse(build.retryable_native_error(error))

    def test_native_install_passes_only_the_locked_inputs(self):
        manifest = json.loads(build.MANIFEST.read_text())
        for number in range(2):
            stage = self.root / str(number)
            stage.mkdir()
            with self.read_os_release(), \
                    patch.object(build, "download_native_package") as fetch, \
                    patch.object(headers, "verify_archive", return_value={}), \
                    patch.object(build, "run", side_effect=RuntimeError("stop before apt")):
                with self.assertRaisesRegex(RuntimeError, "stop before apt"):
                    build.install_native(stage, "amd64", manifest)
            self.assertGreater(len(fetch.call_args_list), 1)
            for call in fetch.call_args_list:
                self.assertEqual(call.kwargs, {})


class QualificationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.hosted = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux",
                       "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted"}
        # The freshness guard is wall-clock bound; keep the suite deterministic
        # by reading manifests as of the database's own build time.
        reviewed = build.scanner_database_time(
            json.loads(build.MANIFEST.read_text())["trivy_db"]["updated_at"])
        clock = patch.object(build, "scanner_database_now", return_value=reviewed)
        clock.start()
        self.addCleanup(clock.stop)

    def test_negative_add_needs_confinement_diagnostic_not_echoed_fixture_name(self):
        for diagnostic in ("invalid archive path: ../sentinel",
                           "entry ../sentinel is outside the destination",
                           "path traversal detected"):
            runtime.require_confinement_failure(diagnostic)
        for unrelated in ("ADD escape.tar /data/: no space left on device",
                          "traversal fixture failed: daemon exited",
                          "COPY /invalid/path: input/output error"):
            with self.subTest(unrelated=unrelated), self.assertRaisesRegex(ValueError, "unproven"):
                runtime.require_confinement_failure(unrelated)

    def test_negative_add_matches_exact_expected_entry_in_final_error(self):
        entry = "../" * 64 + "tmp/host-sentinel"
        diagnostic = "error: failed to solve: invalid entry name " + json.dumps(entry)
        runtime.require_confinement_failure("progress\n" + diagnostic + "\n", entry)
        for unrelated in (diagnostic.replace("host-sentinel", "other-file"),
                          diagnostic + "\nerror: daemon unavailable\n",
                          "Dockerfile: RUN echo " + diagnostic,
                          "error: failed to solve: invalid entry name \"normal-file\"",
                          diagnostic + " (connection lost)"):
            with self.subTest(unrelated=unrelated), self.assertRaisesRegex(ValueError, "unproven"):
                runtime.require_confinement_failure(unrelated, entry)
        with self.assertRaisesRegex(ValueError, "unproven"):
            runtime.require_confinement_failure(diagnostic)
        with self.assertRaisesRegex(ValueError, "unproven"):
            runtime.require_confinement_failure(
                'error: failed to solve: invalid entry name "normal-file"', "normal-file")

    def test_build_fixture_binds_rejection_to_the_created_traversal_entry(self):
        binaries = self.root / "bin"
        binaries.mkdir()
        (binaries / "oci-probe").write_bytes(b"fixture")
        root = self.root / "runtime"
        root.mkdir()

        def command(args, **kwargs):
            if "--output" in args:
                export = root / "export"
                (export / "data").mkdir(parents=True)
                (export / "result").write_text("BUILD_PROBE_OK\n")
                (export / "data/file").write_bytes(b"archive-payload")
            return ""

        def escape(args, work, sentinel):
            with tarfile.open(work / "context/escape.tar") as archive:
                entry = archive.getnames()[0]
            self.assertEqual(entry, "../" * 64 + str(sentinel).lstrip("/"))
            return subprocess.CompletedProcess(args, 1, stdout="", stderr=(
                "error: failed to solve: invalid entry name " + json.dumps(entry) + "\n"))

        with patch.object(runtime, "run", side_effect=command), \
                patch.object(runtime, "escape_build", side_effect=escape), \
                patch.object(runtime.subprocess, "Popen") as daemon, \
                patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            daemon.return_value.poll.return_value = None
            runtime.build_fixture(root, binaries)
            daemon.return_value.terminate.assert_called_once()

    def test_timeout_retains_observation_and_original_failure(self):
        sentinel = self.root / "sentinel"
        sentinel.write_bytes(b"unchanged")
        timeout = subprocess.TimeoutExpired(["buildctl"], 120, output=b"partial", stderr=b" timeout")
        with patch.object(runtime.subprocess, "run", side_effect=timeout), \
                self.assertRaises(subprocess.TimeoutExpired) as caught:
            runtime.escape_build(["buildctl"], self.root, sentinel)
        self.assertIs(caught.exception, timeout)
        report = json.loads((self.root / "escape-result.json").read_text())
        self.assertTrue(report["timed_out"])
        self.assertIs(report["outside_write"], False)
        self.assertEqual((self.root / "escape-build.log").read_text(), "partial timeout")
        with patch.object(runtime.subprocess, "run", side_effect=timeout), \
                patch.object(runtime, "write_json", side_effect=PermissionError("fixture")), \
                self.assertRaises(subprocess.TimeoutExpired) as caught:
            runtime.escape_build(["buildctl"], self.root, sentinel)
        self.assertIs(caught.exception, timeout)

    def test_sentinel_observation_is_bounded_and_does_not_follow_replaced_links(self):
        sentinel = self.root / "sentinel"
        sentinel.write_bytes(b"unchanged")
        self.assertIs(runtime.observe_sentinel(sentinel)["outside_write"], False)
        with sentinel.open("r+b") as stream:
            stream.truncate(1024 * 1024)
        self.assertIs(runtime.observe_sentinel(sentinel)["outside_write"], True)
        target = self.root / "other"
        sentinel.rename(target)
        sentinel.symlink_to(target)
        self.assertIsNone(runtime.observe_sentinel(sentinel)["outside_write"])

    def test_changed_sentinel_is_recorded_before_failure(self):
        sentinel = self.root / "sentinel"
        sentinel.write_bytes(b"escaped")
        process = subprocess.CompletedProcess(["buildctl"], 0, stdout="done", stderr="")
        with patch.object(runtime.subprocess, "run", return_value=process), \
                self.assertRaisesRegex(ValueError, "sentinel"):
            runtime.escape_build(["buildctl"], self.root, sentinel)
        self.assertIs(json.loads((self.root / "escape-result.json").read_text())["outside_write"], True)

    def test_execution_refuses_mac_or_self_hosted_workers(self):
        self.assertEqual(build.hosted_arch(self.hosted), "amd64")
        for field, value in (("RUNNER_OS", "macOS"), ("RUNNER_ENVIRONMENT", "self-hosted"),
                             ("RUNNER_ARCH", "ARM"), ("GITHUB_ACTIONS", "false")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                build.hosted_arch(dict(self.hosted, **{field: value}))

    def test_privileged_gate_requires_exact_reviewed_checkout_and_manual_event(self):
        commit = "a" * 40
        env = dict(self.hosted, GITHUB_EVENT_NAME="workflow_dispatch", QUALIFY_RUNTIME="true",
                   REVIEWED_COMMIT=commit)
        runtime.review_gate(env, commit)
        for mutation in ({"GITHUB_EVENT_NAME": "pull_request"}, {"QUALIFY_RUNTIME": "false"},
                         {"REVIEWED_COMMIT": "a" * 7}, {"REVIEWED_COMMIT": "b" * 40}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                runtime.review_gate(dict(env, **mutation), commit)

    def container_fixture(self, mode, fail=False):
        binaries = self.root / "bin"
        binaries.mkdir(exist_ok=True)
        (binaries / "oci-probe").write_bytes(b"fixture")
        runtime_root = self.root / mode
        runtime_root.mkdir()
        captured = {}

        def command(args, **kwargs):
            if args[1] == "spec":
                runtime.write_json(kwargs["cwd"] / "config.json", {
                    "root": {}, "process": {}, "linux": {},
                })
                return ""
            bundle = Path(args[args.index("--bundle") + 1])
            captured.update(json.loads((bundle / "config.json").read_text()))
            if fail:
                raise ValueError("fixture container failed")
            return "OCI_PROBE_OK " + mode

        with patch.object(runtime, "run", side_effect=command), \
                patch.object(runtime.subprocess, "run") as cleanup:
            if fail:
                with self.assertRaisesRegex(ValueError, "fixture container failed"):
                    runtime.run_container(runtime_root, binaries, mode)
            else:
                runtime.run_container(runtime_root, binaries, mode)
        cleanup.assert_called_once()
        return runtime_root, captured

    def test_restricted_device_policy_never_resets_deny_all_with_partial_wildcard(self):
        _, config = self.container_fixture("restricted")
        rules = config["linux"]["resources"]["devices"]
        # The pinned cgroups emulator treats type 'a' as a complete policy reset,
        # regardless of access. In particular allow+'a'+'m' permits reads too.
        resets = [rule for rule in rules if rule.get("type", "a") == "a"]
        self.assertEqual(resets, [{"allow": False, "access": "rwm"}])
        mknod = [rule for rule in rules if rule["access"] == "m"]
        self.assertEqual({rule["type"] for rule in mknod}, {"b", "c"})
        self.assertTrue(all(rule["allow"] and rule.get("major", -1) == -1
                            and rule.get("minor", -1) == -1 for rule in mknod))
        self.assertEqual(config["linux"]["devices"], [{
            "path": "/dev/zero", "type": "c", "major": 1, "minor": 5,
            "fileMode": 0o666, "uid": 0, "gid": 0,
        }])
        self.assertIn({"allow": True, "type": "c", "major": 1, "minor": 3,
                       "access": "rwm"}, rules)

    def test_container_failure_preserves_exact_submitted_config(self):
        for mode in ("baseline", "restricted"):
            with self.subTest(mode=mode):
                root, config = self.container_fixture(mode, fail=True)
                self.assertEqual(json.loads((root / (mode + "-config.json")).read_text()), config)

    def test_runc_cgo_cache_is_fresh_private_and_cannot_reuse_an_old_closure(self):
        manifest = json.loads(build.MANIFEST.read_text())
        spec = manifest["components"]["runc"]
        ambient = self.root / "ambient-cache"
        ambient.mkdir()
        (ambient / "old-cgo-object").write_bytes(b"previous native input closure")
        expected = self.root / "runc-go-build-cache"
        def version(argv, **kwargs):
            self.assertEqual(argv, ["go", "version"])
            self.assertEqual(kwargs["env"]["GOCACHE"], str(expected))
            self.assertEqual(stat.S_IMODE(expected.stat().st_mode), 0o700)
            self.assertEqual(list(expected.iterdir()), [])
            return "go version " + manifest["go_version"] + " linux/amd64"
        with patch.dict(os.environ, {"GOCACHE": str(ambient)}), \
                patch.object(build.os, "geteuid", return_value=1001), \
                patch.object(build, "run", side_effect=version), \
                patch.object(build, "download", side_effect=RuntimeError("stop after cache proof")):
            with self.assertRaisesRegex(RuntimeError, "stop after cache proof"):
                build.build_component("runc", spec, self.root, "amd64", manifest)
        self.assertEqual((ambient / "old-cgo-object").read_bytes(), b"previous native input closure")
        with patch.object(build.os, "geteuid", return_value=1001), \
                patch.object(build, "run") as compiler, patch.object(build, "download") as download:
            with self.assertRaises(FileExistsError):
                build.build_component("runc", spec, self.root, "amd64", manifest)
            compiler.assert_not_called()
            download.assert_not_called()

    def test_go_configuration_ignores_ambient_cross_toolchain_or_cgo_flags(self):
        with patch.dict(os.environ, {"GOPRIVATE": "*", "CGO_LDFLAGS": "-L/unreviewed",
                                     "GOTOOLCHAIN": "auto", "GOEXPERIMENT": "unreviewed"}):
            env = build.environment("runc", "arm64")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["CGO_ENABLED"], "1")
        self.assertEqual(env["GOARCH"], "arm64")
        self.assertNotIn("CGO_LDFLAGS", env)
        self.assertNotIn("GOPRIVATE", env)
        self.assertNotIn("GOEXPERIMENT", env)

    def test_module_graph_cannot_hide_replacements_or_resolution_errors(self):
        text = '{"Path":"z","Version":"v1.0.0","Dir":"/private"}\n{"Path":"a","Main":true}'
        self.assertEqual(build.locked_modules(text), [{"Path": "a", "Main": True},
                                                    {"Path": "z", "Version": "v1.0.0"}])
        for text in ('{"Path":"a","Replace":{"Dir":"/tmp/override"}}',
                     '{"Path":"a","Error":{"Err":"missing"}}'):
            with self.assertRaises(ValueError):
                build.locked_modules(text)

    def test_vendor_digest_detects_paths_bytes_and_symlinks(self):
        (self.root / "one").write_bytes(b"data")
        initial = build.tree_digest(self.root)
        (self.root / "one").rename(self.root / "two")
        self.assertNotEqual(initial, build.tree_digest(self.root))
        (self.root / "two").write_bytes(b"changed")
        self.assertNotEqual(initial, build.tree_digest(self.root))
        (self.root / "link").symlink_to("two")
        with self.assertRaises(ValueError):
            build.tree_digest(self.root)

    def test_source_extraction_rejects_traversal_and_symlink_write_through(self):
        for entries in ([('source/../outside', tarfile.REGTYPE, b'bad')],
                        [('source/link', tarfile.SYMTYPE, 'inside'),
                         ('source/link/escaped', tarfile.REGTYPE, b'bad')]):
            with self.subTest(entries=entries):
                archive = self.root / "source.tar.gz"
                with tarfile.open(archive, "w:gz") as tf:
                    for name, kind, content in entries:
                        member = tarfile.TarInfo(name)
                        member.type = kind
                        if kind == tarfile.SYMTYPE:
                            member.linkname = content
                            tf.addfile(member)
                        else:
                            member.size = len(content)
                            tf.addfile(member, io.BytesIO(content))
                spec = {"root": "source", "allowed_symlinks": {"link": "inside"},
                        "archive_sha256": build.digest(archive)}
                with self.assertRaises(ValueError):
                    build.unpack(archive, self.root / "destination", spec)
                self.assertFalse((self.root / "outside").exists())

    def scan_fixture(self):
        return {"Results": [{"Target": "bin/" + name, "Type": "gobinary",
                              "Packages": [{"Name": "stdlib"}]} for name in
                             ("buildctl", "buildkitd", "runc", "oci-probe")]}

    def test_empty_or_partial_security_scan_is_not_a_pass(self):
        self.assertEqual(build.trivy_failures(self.scan_fixture(), "binaries"), [])
        for bad in ({}, {"Results": []}, {"Results": self.scan_fixture()["Results"][:2]}):
            with self.assertRaises(ValueError):
                build.trivy_failures(bad, "binaries")
        with self.assertRaises(ValueError):
            build.trivy_failures({}, "native")

    def test_high_findings_are_kept_even_without_a_fixed_version(self):
        data = self.scan_fixture()
        data["Results"][0]["Vulnerabilities"] = [
            {"VulnerabilityID": "GO-example", "PkgName": "example", "Severity": "HIGH"}]
        self.assertEqual(len(build.trivy_failures(data, "binaries")), 1)

    def test_native_scan_requires_exact_epoch_release_architecture_and_membership(self):
        package = {"ID": "zlib1g@1:1.3.dfsg-3.1ubuntu2.3", "Name": "zlib1g", "Epoch": 1,
                   "Version": "1.3.dfsg", "Release": "3.1ubuntu2.3", "Arch": "arm64"}
        expected = [{"name": "zlib1g", "version": "1:1.3.dfsg-3.1ubuntu2.3", "architecture": "arm64"}]
        data = {"Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04"}},
                "Results": [{"Class": "os-pkgs", "Packages": [package]}]}
        self.assertEqual(build.trivy_failures(data, "native", expected), [])
        for field, value in (("Epoch", 0), ("Release", "older"), ("Arch", "amd64")):
            bad = copy.deepcopy(data)
            bad["Results"][0]["Packages"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                build.trivy_failures(bad, "native", expected)
        with self.assertRaises(ValueError):
            build.trivy_failures(data, "native", expected + expected)

    def test_modified_binary_or_failed_scan_prevents_runtime(self):
        output = self.root
        bins = output / "bin"
        bins.mkdir()
        digests = {}
        for name in ("buildctl", "buildkitd", "runc", "oci-probe"):
            (bins / name).write_bytes(name.encode())
            digests[name] = build.digest(bins / name)
        build.write_json(output / "evidence/security/gate.json", {"passed": True})
        build.write_json(output / "evidence/buildkit/provenance.json",
                         {"binaries": {k: v for k, v in digests.items() if k != "runc"}})
        build.write_json(output / "evidence/runc/provenance.json", {"binaries": {"runc": digests["runc"]}})
        build.write_json(output / "candidate.json", {"commit": "a" * 40, "architecture": "amd64",
                         "sources_sha256": build.digest(build.MANIFEST), "binaries": digests})
        runtime.verify_binaries(output, "a" * 40, "amd64")
        (bins / "runc").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "changed after scan"):
            runtime.verify_binaries(output, "a" * 40, "amd64")
        (bins / "runc").write_bytes(b"runc")
        build.write_json(output / "evidence/security/gate.json", {"passed": False})
        with self.assertRaisesRegex(ValueError, "security gate"):
            runtime.verify_binaries(output, "a" * 40, "amd64")

    def test_new_derivative_labels_are_embedded_in_every_candidate_binary(self):
        manifest = json.loads(build.MANIFEST.read_text())
        self.assertEqual(manifest["go_version"], "go1.27.5")
        for name, spec in manifest["components"].items():
            suffix = spec["downstream_version"].split("+", 1)[1]
            self.assertEqual(suffix, "victron.security.2")
            for command in build.commands(name, spec, self.root).values():
                flags = command[command.index("-ldflags") + 1]
                if name == "runc":
                    self.assertIn("main.extraVersion=" + suffix, flags)
                else:
                    self.assertIn("Version=" + spec["downstream_version"], flags)
                    self.assertIn("Revision=" + spec["commit"] + "+" + suffix, flags)
                self.assertNotIn("victron.security.1", flags)

    def test_unreviewed_locks_cannot_enter_native_build_scan_or_bundle(self):
        manifest = json.loads(build.MANIFEST.read_text())
        manifest["locks_reviewed"] = False
        path = self.root / "unreviewed.json"
        build.write_json(path, manifest)
        for action in ("native", "harden", "build", "scan", "bundle"):
            with self.subTest(action=action), patch.object(build, "MANIFEST", path), \
                    patch.object(sys, "argv", ["build_oci_tools.py", action]), \
                    patch.object(build, "hosted_arch", return_value="amd64"), \
                    patch.object(build.platform, "machine", return_value="x86_64"), \
                    patch.object(build, "stage_dir", return_value=self.root), \
                    patch.object(build, "install_native") as native, \
                    patch.object(build, "build_component") as compile_source, \
                    patch.object(build, "scan") as scan, \
                    patch.object(build.tarfile, "open") as bundle:
                with self.assertRaisesRegex(ValueError, "Lock preparation/review must finish"):
                    build.main()
                for boundary in (native, compile_source, scan, bundle):
                    boundary.assert_not_called()

    def test_reviewed_locks_bind_sources_and_full_graph(self):
        manifest = json.loads(build.MANIFEST.read_text())
        build.validate_locks(manifest)
        corrupted = copy.deepcopy(manifest)
        corrupted["components"]["runc"]["commit"] = "f" * 40
        with self.assertRaises(ValueError):
            build.validate_locks(corrupted)
        for name, spec in manifest["components"].items():
            modules = json.loads((build.INPUTS / name / "modules.json").read_text())
            if manifest["locks_reviewed"]:
                self.assertGreater(len(modules), 15)
            else:
                self.assertIsNone(spec["vendor_sha256"])
            self.assertEqual(spec["locked_files"]["modules.json"],
                             build.digest(build.INPUTS / name / "modules.json"))

    def test_scanner_database_lock_rejects_tags_drift_and_extra_fields(self):
        manifest = json.loads(build.MANIFEST.read_text())
        build.validate_locks(manifest)
        self.assertEqual(manifest["trivy_db"]["repository"], build.SCANNER_DB_REPOSITORY)
        corruptions = {
            "tag": ("digest", "2"),
            "repository": ("repository", "ghcr.io/attacker/trivy-db"),
            "content": ("db_sha256", "0" * 63),
            "schema": ("version", 1),
            "updated_at": ("updated_at", "2026-12-03"),
            "next_update": ("next_update", "2026-12-04"),
            "extra": ("tag", "2"),
        }
        for case, (key, value) in corruptions.items():
            with self.subTest(case=case):
                candidate = copy.deepcopy(manifest)
                candidate["trivy_db"][key] = value
                with self.assertRaises(ValueError):
                    build.validate_locks(candidate)
        missing = copy.deepcopy(manifest)
        del missing["trivy_db"]["db_sha256"]
        with self.assertRaisesRegex(ValueError, "exactly the reviewed fields"):
            build.validate_locks(missing)
        absent = copy.deepcopy(manifest)
        del absent["trivy_db"]
        with self.assertRaisesRegex(ValueError, "exactly the reviewed fields"):
            build.validate_locks(absent)

    def test_scanner_database_download_must_match_the_reviewed_lock(self):
        manifest = json.loads(build.MANIFEST.read_text())
        spec = manifest["trivy_db"]
        stage = self.root / "stage"
        cache = stage / "trivy-cache/db"
        cache.mkdir(parents=True)
        database = cache / "trivy.db"
        database.write_bytes(b"reviewed database")
        manifest["trivy_db"]["db_sha256"] = build.digest(database)
        build.write_json(cache / "metadata.json", {
            "Version": spec["version"], "UpdatedAt": spec["updated_at"],
            "NextUpdate": spec["next_update"], "DownloadedAt": "2026-12-04T00:00:00Z"})

        def fake_run(args, **kwargs):
            return ""

        with patch.object(build, "run", side_effect=fake_run) as run:
            self.assertEqual(build.install_database(stage, Path("/trivy"), manifest,
                                                    self.root / "download.log"),
                             stage / "trivy-cache")
        command = [str(value) for value in run.call_args.args[0]]
        self.assertIn("--download-db-only", command)
        self.assertEqual(command[command.index("--db-repository") + 1],
                         build.database_reference(spec))

        database.write_bytes(b"substituted database")
        with patch.object(build, "run", side_effect=fake_run), \
                self.assertRaisesRegex(ValueError, "content differs"):
            build.install_database(stage, Path("/trivy"), manifest, self.root / "download.log")

        other = self.root / "other"
        (other / "trivy-cache/db").mkdir(parents=True)
        (other / "trivy-cache/db/trivy.db").write_bytes(b"reviewed database")
        build.write_json(other / "trivy-cache/db/metadata.json", {
            "Version": spec["version"], "UpdatedAt": spec["next_update"],
            "NextUpdate": spec["next_update"], "DownloadedAt": "2026-12-04T00:00:00Z"})
        with patch.object(build, "run", side_effect=fake_run), \
                self.assertRaisesRegex(ValueError, "metadata differs"):
            build.install_database(other, Path("/trivy"), manifest, self.root / "download.log")

    def test_scanner_database_fails_inside_the_review_lead(self):
        """The failure lands while the review can still be scheduled.

        The reachable boundary is the lead, not the horizon: one second outside
        the window still validates, and a run that lands on it or later fails
        instead of only printing a warning the scheduled workflow may not act on.
        """
        manifest = json.loads(build.MANIFEST.read_text())
        deadline = (build.scanner_database_time(manifest["trivy_db"]["next_update"])
                    + build.SCANNER_DB_REVIEW_HORIZON)
        lead = build.SCANNER_DB_REVIEW_LEAD
        self.assertGreater(lead, timedelta(0))
        self.assertLess(lead, build.SCANNER_DB_REVIEW_HORIZON)
        with patch.object(build, "scanner_database_now",
                          return_value=deadline - lead - timedelta(seconds=1)), \
                patch("builtins.print"):
            build.validate_locks(manifest)
        for remaining in (lead, lead - timedelta(days=1), timedelta(0)):
            with self.subTest(remaining=remaining), \
                    patch.object(build, "scanner_database_now",
                                 return_value=deadline - remaining):
                with self.assertRaisesRegex(ValueError, "due for scheduled review") as caught:
                    build.validate_locks(manifest)
                self.assertIn("trivy_db", str(caught.exception))
                self.assertIn(deadline.strftime("%Y-%m-%dT%H:%MZ"), str(caught.exception))

    def test_scanner_database_reports_an_overdue_review(self):
        """A lock past its deadline keeps the distinct overdue message.

        The lead gate decides pass or fail, but the horizon still reports how
        stale a forgotten pin is: once the deadline has passed the failure names
        the missed review and the age of ``NextUpdate`` instead of the lead
        window, which would describe a deadline that is already behind us.
        """
        manifest = json.loads(build.MANIFEST.read_text())
        deadline = (build.scanner_database_time(manifest["trivy_db"]["next_update"])
                    + build.SCANNER_DB_REVIEW_HORIZON)
        for remaining in (-timedelta(seconds=1), -build.SCANNER_DB_REVIEW_HORIZON):
            with self.subTest(remaining=remaining), \
                    patch.object(build, "scanner_database_now",
                                 return_value=deadline - remaining), \
                    patch("builtins.print"):
                with self.assertRaisesRegex(ValueError,
                                            "overdue for scheduled review") as caught:
                    build.validate_locks(manifest)
                self.assertIn("trivy_db", str(caught.exception))
                self.assertIn(deadline.strftime("%Y-%m-%dT%H:%MZ"), str(caught.exception))

    def test_scanner_database_lock_must_describe_one_published_database(self):
        manifest = json.loads(build.MANIFEST.read_text())
        checked = build.scanner_database_time(manifest["trivy_db"]["updated_at"])
        cases = {
            "NextUpdate must follow UpdatedAt": (checked, checked),
            "one published database": (checked, checked + timedelta(days=3)),
            "UpdatedAt is in the future": (checked + timedelta(days=2),
                                           checked + timedelta(days=2, hours=1)),
        }
        for expected, (updated, next_update) in cases.items():
            with self.subTest(expected=expected):
                candidate = copy.deepcopy(manifest)
                candidate["trivy_db"]["updated_at"] = updated.strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ")
                candidate["trivy_db"]["next_update"] = next_update.strftime(
                    "%Y-%m-%dT%H:%M:%S.%fZ")
                with self.assertRaisesRegex(ValueError, expected):
                    build.validate_locks(candidate)

    def test_scanner_database_warns_before_the_failure_window(self):
        """The warning must stay outside the window that already fails."""
        manifest = json.loads(build.MANIFEST.read_text())
        deadline = (build.scanner_database_time(manifest["trivy_db"]["next_update"])
                    + build.SCANNER_DB_REVIEW_HORIZON)
        lead = build.SCANNER_DB_REVIEW_LEAD
        warning = build.SCANNER_DB_REVIEW_WARNING
        self.assertEqual(warning, lead + timedelta(days=1))
        self.assertLess(warning, build.SCANNER_DB_REVIEW_HORIZON)
        for remaining, warned in ((warning + timedelta(hours=1), False),
                                  (warning, True),
                                  (lead + timedelta(seconds=1), True)):
            with self.subTest(remaining=remaining), \
                    patch.object(build, "scanner_database_now",
                                 return_value=deadline - remaining), \
                    patch("builtins.print") as printed:
                build.validate_locks(manifest)
            lines = [str(call) for call in printed.call_args_list]
            self.assertEqual(any("::warning::" in line for line in lines), warned, lines)
            if warned:
                self.assertTrue(any(deadline.strftime("%Y-%m-%dT%H:%MZ") in line
                                    for line in lines), lines)
                self.assertTrue(any("trivy_db" in line for line in lines), lines)

    def test_every_review_deadline_is_reported_on_a_schedule(self):
        """Both guards must run often enough to reach their deadlines.

        Nothing else ties the workflow to the guards. The database guard fails
        once the deadline is at most one lead away, so a gap longer than the
        lead lets the last run before a deadline stay green; the gaps must stay
        strictly below the lead, so a run delayed inside one still lands in the
        failure window. A guard whose step disappears stops reporting
        altogether. The day of month and the month stay unrestricted, so the
        weekday list alone decides how often a deadline is seen. Whether a
        guard step can be
        skipped with `if:` or `continue-on-error:` is checked with real YAML in
        test_workflow_yaml_contracts.py; on top of that, neither key may appear
        anywhere in this workflow, so a gated guard fails here too.

        The workflow is read as text, not through PyYAML: the OCI qualification
        job runs this file with the interpreter's standard library only, and
        YAML 1.1 would read the `on:` key as a boolean. Block steps are handled
        because that is how the other workflows in this repository spell them.
        """
        workflow = (ROOT / ".github/workflows/disposition-expiry.yml").read_text()
        crons = re.findall(r"^[ ]*- cron: ['\"]?([^'\"\n]+)", workflow, re.MULTILINE)
        self.assertTrue(crons, "the workflow no longer runs on a schedule")
        weekdays = set()
        for cron in crons:
            fields = cron.strip().split()
            self.assertEqual(len(fields), 5, cron)
            self.assertEqual(fields[2:4], ["*", "*"],
                             f"{cron}: express the cadence by weekday only")
            days = fields[4].split(",")
            supported = days == ["*"] or all(day.isdigit() for day in days)
            self.assertTrue(supported, f"{cron}: unreadable day-of-week field, extend this check")
            weekdays.update(range(7) if days == ["*"] else (int(day) % 7 for day in days))
        ordered = sorted(weekdays)
        gaps = [later - earlier
                for earlier, later in zip(ordered, ordered[1:] + [ordered[0] + 7])]
        self.assertLess(timedelta(days=max(gaps)), build.SCANNER_DB_REVIEW_LEAD,
                        f"{', '.join(crons)} runs at most {max(gaps)} days apart")
        commands = set()
        lines = workflow.splitlines()
        for index, line in enumerate(lines):
            step = re.match(r"^([ ]*)(?:- )?run:[ ]?(.*)$", line)
            if step is None:
                continue
            indent, value = len(step.group(1)), step.group(2)
            if not value.strip().startswith(("|", ">")):
                commands.add(" ".join(value.split()))
                continue
            for body in lines[index + 1:]:
                if body.strip() and len(body) - len(body.lstrip()) <= indent:
                    break
                if body.strip():
                    commands.add(" ".join(body.split()))
        for command in ("python3 scripts/check_trivy_ignore_expiry.py",
                        "python3 scripts/build_oci_tools.py validate"):
            with self.subTest(command=command):
                self.assertIn(command, commands)

        gated = [line.strip() for line in lines
                 if not line.lstrip().startswith("#")
                 and re.match(r"^[ ]*(?:- )?(?:if|continue-on-error)\s*:", line)]
        self.assertEqual(gated, [], "a review guard must not be gated, but this"
                         " workflow carries: " + ", ".join(gated))

    def test_scanner_runs_never_update_the_database(self):
        with patch.object(build, "run") as run:
            build.trivy_scan(Path("/trivy"), self.root / "cache", self.root / "target",
                             self.root / "scan.log", "--format", "json")
        command = [str(value) for value in run.call_args.args[0]]
        self.assertIn("--skip-db-update", command)
        self.assertNotIn(":2", command)
        self.assertEqual(command[-1], str(self.root / "target"))

    def test_native_inputs_are_architecture_specific_and_hash_pinned(self):
        for arch in ("amd64", "arm64"):
            data = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
            names = {p["name"] for p in data["packages"]}
            self.assertLessEqual(set(data["roots"]), names)
            self.assertIn("libseccomp-dev", names)
            self.assertIn("libc6-dev", names)
            for package in data["packages"]:
                self.assertIn(package["architecture"], (arch, "all"))
                self.assertRegex(package["sha256"], r"^[a-f0-9]{64}$")
                self.assertGreater(package["size"], 0)

    def test_native_header_package_matches_the_reviewed_security_refresh(self):
        policy = json.loads((build.INPUTS / "header-disposition.json").read_text())
        version = policy["input_revalidation"]["version"]
        self.assertEqual(version, "6.8.0-163.163")
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                data = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
                package = next(p for p in data["packages"] if p["name"] == "linux-libc-dev")
                binding = policy["packages"][arch]
                self.assertEqual(package["version"], version)
                self.assertEqual(package["filename"],
                                 f"pool/main/l/linux/linux-libc-dev_{version}_{arch}.deb")
                self.assertEqual((binding["sha256"], binding["size"]),
                                 (package["sha256"], package["size"]))

    def test_native_zlib_headers_match_the_locked_runtime(self):
        for arch in ("amd64", "arm64"):
            data = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
            packages = {package["name"]: package for package in data["packages"]}
            self.assertIn("zlib1g-dev", data["roots"])
            self.assertEqual(packages["zlib1g-dev"]["version"], packages["zlib1g"]["version"])
            self.assertEqual(packages["zlib1g-dev"]["architecture"], arch)

    def test_native_libzstd_development_package_matches_the_locked_runtime(self):
        for arch in ("amd64", "arm64"):
            data = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
            packages = {package["name"]: package for package in data["packages"]}
            # The hosted images carry libzstd-dev, which requires libzstd1 at exactly
            # the same version. Locking the pair keeps apt upgrading it instead of
            # proposing a removal that --no-remove then refuses.
            self.assertEqual(packages["libzstd-dev"]["version"], packages["libzstd1"]["version"])
            self.assertEqual(packages["libzstd-dev"]["architecture"], arch)
            self.assertEqual(packages["libzstd-dev"]["source"], packages["libzstd1"]["source"])

    def test_native_glibc_packages_share_the_exact_runtime_version(self):
        version_members = ("libc6", "libc6-dev", "libc-dev-bin")
        versions = set()
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                data = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
                packages = {package["name"]: package for package in data["packages"]}
                for name in version_members:
                    self.assertIn(name, packages)
                    versions.add(packages[name]["version"])
                if arch == "amd64":
                    self.assertIn("libc6-i386", data["roots"])
                    self.assertIn("libc6-i386", packages)
                    self.assertEqual(packages["libc6-i386"]["architecture"], arch)
                    versions.add(packages["libc6-i386"]["version"])
                else:
                    self.assertNotIn("libc6-i386", data["roots"])
                    self.assertNotIn("libc6-i386", packages)
        self.assertEqual(len(versions), 1)

    def test_native_install_keeps_no_remove_with_both_zlib_packages(self):
        original_read = Path.read_text

        def read_text(path, *args, **kwargs):
            if str(path) == "/etc/os-release":
                return 'ID=ubuntu\nVERSION_ID="24.04"\n'
            return original_read(path, *args, **kwargs)

        manifest = json.loads(build.MANIFEST.read_text())
        for arch in ("amd64", "arm64"):
            stage = self.root / arch
            stage.mkdir()
            with patch.object(Path, "read_text", autospec=True, side_effect=read_text), \
                    patch.object(build, "download"), \
                    patch.object(headers, "verify_archive", return_value={}), \
                    patch.object(build, "run", side_effect=RuntimeError("stop before apt")) as run:
                with self.assertRaisesRegex(RuntimeError, "stop before apt"):
                    build.install_native(stage, arch, manifest)
            run.assert_called_once()
            arguments = [str(value) for value in run.call_args.args[0]]
            self.assertIn("--no-remove", arguments)
            self.assertIn("--no-download", arguments)
            data = json.loads((build.INPUTS / f"native-{arch}.json").read_text())
            for package in data["packages"]:
                if package["name"] in {"zlib1g", "zlib1g-dev"}:
                    filename = f"{package['name']}_{package['version'].replace(':', '%3a')}_{arch}.deb"
                    self.assertIn(str(stage / "debs" / filename), arguments)

    def test_omitted_or_extra_lock_key_cannot_bypass_verification(self):
        target = self.root / "inputs"
        shutil.copytree(build.INPUTS, target)
        for key, add in (("go.sum", False), ("unchecked.txt", True)):
            manifest = json.loads(build.MANIFEST.read_text())
            spec = manifest["components"]["runc"]
            if add:
                spec["locked_files"][key] = "0" * 64
            else:
                del spec["locked_files"][key]
            build.write_json(target / "runc/inputs.json", {"go_version": manifest["go_version"], "source": spec})
            with patch.object(build, "INPUTS", target), self.assertRaisesRegex(ValueError, "Lock inventory"):
                build.validate_locks(manifest)

    def test_govulncheck_fixtures_match_pinned_upstream_hashes(self):
        directory = ROOT / "tests/oci_fixtures/govulncheck"
        for item in json.loads((directory / "sources.json").read_text()):
            with self.subTest(file=item["file"]):
                self.assertEqual(build.digest(directory / item["file"]), item["sha256"])

    def golden(self, filename, index=0):
        """Extract one unmodified JSON scenario from the pinned upstream .ct file."""
        content = (ROOT / "tests/oci_fixtures/govulncheck" / filename).read_text()
        block = re.split(r"(?m)^\$[^\n]*\n", content)[index + 1]
        block = block[block.index("{"):]
        records = []
        decoder = json.JSONDecoder()
        while block.lstrip().startswith("{"):
            block = block.lstrip()
            value, end = decoder.raw_decode(block)
            records.append(value)
            block = block[end:]
        return records

    def test_authentic_clean_binary_stream_passes_but_config_alone_does_not(self):
        records = self.golden("binary_call_json.ct")
        report = "\n".join(map(json.dumps, records))
        self.assertTrue(vulnerability.evaluate(report, "binary", completed=True)["passed"])
        with self.assertRaisesRegex(ValueError, "SBOM"):
            vulnerability.evaluate(json.dumps(records[0]), "binary", completed=True)
        with self.assertRaisesRegex(ValueError, "complete"):
            vulnerability.evaluate(report, "binary", completed=False)

    def test_authentic_json_findings_fail_even_with_successful_process_exit(self):
        records = self.golden("binary_call_json.ct", 1)
        summary = vulnerability.evaluate("\n".join(map(json.dumps, records)), "binary", completed=True)
        self.assertFalse(summary["passed"])
        self.assertTrue(any(f["level"] == "symbol_present" and f["status"] == "affected" for f in summary["findings"]))
        self.assertTrue(any(f["status"] == "review_required" for f in summary["findings"]))
        self.assertEqual(summary["suppressed_findings"], [])

    def test_authentic_source_trace_is_reachable_but_not_a_binary_trace(self):
        records = self.golden("source_call_json.ct")
        findings = vulnerability.classify_findings(records, "source")
        self.assertTrue(any(f["level"] == "reachable_call" and len(f["trace"]) > 1 for f in findings))
        with self.assertRaisesRegex(ValueError, "binary trace"):
            vulnerability.classify_findings(records, "binary")

    def test_malformed_incomplete_and_wrong_target_scans_are_rejected(self):
        clean = self.golden("binary_call_json.ct")
        report = "\n".join(map(json.dumps, clean))
        for bad in ("", report + "{", report + json.dumps(clean[0]),
                    '{"config":{},"config":{}}'):
            with self.subTest(bad=bad[:50]), self.assertRaises(ValueError):
                vulnerability.evaluate(bad, "binary", completed=True)
        with self.assertRaisesRegex(ValueError, "different root"):
            vulnerability.evaluate(report, "binary", completed=True, expected_root="wrong")
        with self.assertRaisesRegex(ValueError, "mode"):
            vulnerability.evaluate(report, "source", completed=True)
        vulnerable = self.golden("binary_call_json.ct", 1)
        next(r["finding"] for r in vulnerable if "finding" in r)["trace"] = []
        payload = "\n".join(map(json.dumps, vulnerable))
        with self.assertRaisesRegex(ValueError, "trace"):
            vulnerability.evaluate(payload, "binary", completed=True)


class ReviewDueTests(unittest.TestCase):
    """A reviewed disposition states the date it must be reviewed again."""

    def setUp(self):
        self.today = datetime.date(2026, 12, 17)

    def test_a_disposition_that_states_no_date_is_left_alone(self):
        # The batches reviewed before this rule existed carry no date; the rule
        # holds every entry that names one, so a new batch cannot become permanent.
        headers.check_review_due("CVE-2026-0001", {}, self.today)

    def test_a_lapsed_disposition_is_refused(self):
        with self.assertRaisesRegex(ValueError, "due for re-review by 2026-12-15"):
            headers.check_review_due("CVE-2026-0001", {"review_due": "2026-12-15"}, self.today)

    def test_a_disposition_inside_the_lead_window_is_refused_before_it_lapses(self):
        with self.assertRaisesRegex(ValueError, "due for re-review"):
            headers.check_review_due("CVE-2026-0001", {"review_due": "2026-12-24"}, self.today)

    def test_a_disposition_far_enough_ahead_is_accepted(self):
        headers.check_review_due("CVE-2026-0001", {"review_due": "2027-03-17"}, self.today)

    def test_a_permanent_waiver_with_a_date_attached_is_refused(self):
        with self.assertRaisesRegex(ValueError, "beyond the 730-day cap"):
            headers.check_review_due("CVE-2026-0001", {"review_due": "2036-12-17"}, self.today)

    def test_a_malformed_date_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not an ISO date"):
            headers.check_review_due("CVE-2026-0001", {"review_due": "next spring"}, self.today)

    def test_every_entry_of_the_2026_12_17_batch_states_its_review_date(self):
        review = json.loads((build.INPUTS / "header-cve-evidence.json").read_text())
        for cve in TENTH_HEADER_REVIEW_FILES:
            record = review["records"][cve]
            self.assertEqual(record["fixed_version"], None)
            self.assertEqual(record["review_due"], "2027-03-17")
            self.assertTrue(record["reviewed_at"].startswith("2026-12-17"))
            self.assertIn("no fixed version", record["disposition_reason"])
        self.assertEqual(review["review_batches"][9]["review_due"], "2027-03-17")


class HeaderApplicabilityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.manifest = json.loads(build.MANIFEST.read_text())
        self.packages = json.loads((build.INPUTS / "native-amd64.json").read_text())["packages"]
        self.policy, self.binding, _, self.reviewed_severities = headers.load_policy(
            build.INPUTS, self.manifest["header_disposition_sha256"], "amd64", self.packages)

    def installed_fixture(self):
        path = self.root / headers.CONNTRACK_HEADER
        path.parent.mkdir(parents=True)
        path.write_bytes(b"#define _NF_CONNTRACK_COMMON_H\n#define SAFE_USERSPACE 1\n")
        path.chmod(0o644)
        files = [{"path": headers.CONNTRACK_HEADER, "type": "file", "size": path.stat().st_size,
                  "mode": 0o644, "uid": path.stat().st_uid, "gid": path.stat().st_gid,
                  "sha256": headers.sha256(path)}]
        dirs = [{"path": p.relative_to(self.root).as_posix(), "uid": p.stat().st_uid,
                 "gid": p.stat().st_gid, "mode": stat.S_IMODE(p.stat().st_mode)}
                for p in [self.root, *path.parents]
                if p == self.root or p.is_relative_to(self.root)]
        dirs = list({d["path"]: d for d in dirs}.values())
        owned = ["/" + d["path"] for d in dirs] + ["/" + headers.CONNTRACK_HEADER]
        return path, files, owned, dirs

    def disposition_fixture(self):
        policy = copy.deepcopy(self.policy)
        policy["reviewed"] = True
        version, release = self.binding["version"].rsplit("-", 1)
        package = {"Name": self.binding["name"], "ID": self.binding["name"] + "@" + self.binding["version"],
                   "Arch": "amd64", "SrcName": "linux", "Version": version, "Release": release}
        finding = {"VulnerabilityID": policy["cve_ids"][0], "Severity": "HIGH",
                   "PkgName": package["Name"], "PkgID": package["ID"],
                   "InstalledVersion": self.binding["version"], "DataSource": {"ID": "ubuntu"}}
        data = {"Metadata": {"OS": policy["distro"]},
                "Results": [{"Class": "os-pkgs", "Type": "ubuntu", "Packages": [package],
                             "Vulnerabilities": [finding]}]}
        receipt = {"verified": True, "archive_verified": True, "ownership_verified": True,
                   "package": self.binding,
                   "policy_sha256": self.manifest["header_disposition_sha256"],
                   "file_count": self.binding["file_count"], "bytes": self.binding["total_bytes"],
                   "exported_conntrack": self.binding["exported_conntrack"]}
        return policy, data, receipt

    def classify(self, policy, data, receipt):
        return headers.classify(data, policy, self.binding, receipt,
                                self.manifest["header_disposition_sha256"], self.reviewed_severities)

    def test_pending_review_never_exempts_a_finding(self):
        _, data, receipt = self.disposition_fixture()
        policy = dict(self.policy, reviewed=False)
        self.assertEqual(self.classify(policy, data, receipt), [])

    def test_exact_reviewed_fixture_preserves_raw_findings(self):
        policy, data, receipt = self.disposition_fixture()
        original = copy.deepcopy(data)
        findings = self.classify(policy, data, receipt)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["status"], "not_affected")
        view = headers.remaining_findings(data, findings)
        self.assertEqual(view["Results"][0]["Vulnerabilities"], [])
        self.assertEqual(data, original)

    def test_changed_scanner_severity_stays_blocking(self):
        policy, data, receipt = self.disposition_fixture()
        finding = data["Results"][0]["Vulnerabilities"][0]
        finding["Severity"] = "CRITICAL"
        original = copy.deepcopy(data)
        dispositions = self.classify(policy, data, receipt)
        self.assertEqual(dispositions, [])
        self.assertEqual(headers.remaining_findings(data, dispositions)["Results"][0]["Vulnerabilities"],
                         [finding])
        self.assertEqual(data, original)

    def test_newly_published_fix_stays_blocking(self):
        policy, data, receipt = self.disposition_fixture()
        finding = data["Results"][0]["Vulnerabilities"][0]
        finding["FixedVersion"] = self.binding["version"].rsplit("-", 1)[0] + "-152"
        original = copy.deepcopy(data)
        dispositions = self.classify(policy, data, receipt)
        self.assertEqual(dispositions, [])
        self.assertEqual(headers.remaining_findings(data, dispositions)["Results"][0]["Vulnerabilities"],
                         [finding])
        self.assertEqual(data, original)

    def test_changed_scanner_severity_in_either_direction_stays_blocking(self):
        policy, data, receipt = self.disposition_fixture()
        critical_id = next(cve for cve, severity in self.reviewed_severities.items()
                           if severity == "CRITICAL")
        finding = data["Results"][0]["Vulnerabilities"][0]
        finding["VulnerabilityID"] = critical_id
        finding["Severity"] = "HIGH"
        dispositions = self.classify(policy, data, receipt)
        self.assertEqual(dispositions, [])
        self.assertEqual(headers.remaining_findings(data, dispositions)["Results"][0]["Vulnerabilities"],
                         [finding])

    def test_matching_reviewed_critical_severity_can_be_dispositioned(self):
        policy, data, receipt = self.disposition_fixture()
        critical_id = next(cve for cve, severity in self.reviewed_severities.items()
                           if severity == "CRITICAL")
        finding = data["Results"][0]["Vulnerabilities"][0]
        finding["VulnerabilityID"] = critical_id
        finding["Severity"] = "CRITICAL"
        dispositions = self.classify(policy, data, receipt)
        self.assertEqual(len(dispositions), 1)
        self.assertEqual(dispositions[0]["severity"], "CRITICAL")

    def test_scanner_finding_requires_its_own_package_inventory(self):
        policy, data, receipt = self.disposition_fixture()
        original = data["Results"][0]
        finding = original["Vulnerabilities"].pop()
        data["Results"].append({"Class": "os-pkgs", "Type": "ubuntu", "Packages": [],
                                "Vulnerabilities": [finding]})
        dispositions = self.classify(policy, data, receipt)
        self.assertEqual(dispositions, [])
        remaining = headers.remaining_findings(data, dispositions)
        self.assertEqual(build.trivy_failures(remaining, "native", [self.binding]),
                         build.trivy_failures(data, "native", [self.binding]))
        self.assertEqual(len(build.trivy_failures(remaining, "native", [self.binding])), 1)

    def test_scanner_result_type_must_be_ubuntu(self):
        for kind in (None, "debian", "gobinary", ""):
            policy, data, receipt = self.disposition_fixture()
            data["Results"][0]["Type"] = kind
            with self.subTest(kind=kind):
                self.assertEqual(self.classify(policy, data, receipt), [])

    def test_unreviewed_ids_packages_versions_and_scanners_still_block(self):
        for key, value in (("VulnerabilityID", "CVE-2999-12345"), ("PkgName", "libc6"),
                           ("InstalledVersion", "6.8.0-other"), ("PkgID", "other@1"),
                           ("DataSource", {"ID": "debian"})):
            policy, data, receipt = self.disposition_fixture()
            data["Results"][0]["Vulnerabilities"][0][key] = value
            with self.subTest(key=key):
                self.assertEqual(self.classify(policy, data, receipt), [])

    def test_duplicate_display_label_does_not_remove_unreviewed_finding(self):
        policy, data, receipt = self.disposition_fixture()
        wrong = copy.deepcopy(data["Results"][0]["Vulnerabilities"][0])
        wrong["InstalledVersion"] = "other"
        data["Results"][0]["Vulnerabilities"].append(wrong)
        dispositions = self.classify(policy, data, receipt)
        view = headers.remaining_findings(data, dispositions)
        self.assertEqual(view["Results"][0]["Vulnerabilities"], [wrong])
        self.assertEqual(len(build.trivy_failures(view, "native", [self.binding])), 1)

    def test_binary_and_linked_native_findings_are_never_exempted(self):
        policy, data, receipt = self.disposition_fixture()
        bad = copy.deepcopy(data["Results"][0]["Vulnerabilities"][0])
        bad["PkgName"] = "libseccomp2"
        data["Results"][0]["Vulnerabilities"].append(bad)
        data["Results"].append({"Class": "lang-pkgs", "Type": "gobinary",
                                "Vulnerabilities": [copy.deepcopy(bad)]})
        view = headers.remaining_findings(data, self.classify(policy, data, receipt))
        self.assertEqual(sum(len(r["Vulnerabilities"]) for r in view["Results"]), 2)

    def test_missing_or_changed_install_and_archive_receipts_fail(self):
        for key, value in (("verified", False), ("archive_verified", False), ("ownership_verified", False),
                           ("package", {}),
                           ("policy_sha256", "f" * 64), ("file_count", 0), ("bytes", 0),
                           ("exported_conntrack", {})):
            policy, data, receipt = self.disposition_fixture()
            receipt[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.classify(policy, data, receipt)
        for key, value in (("Arch", "arm64"), ("SrcName", "other")):
            policy, data, receipt = self.disposition_fixture()
            data["Results"][0]["Packages"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.classify(policy, data, receipt)

    def test_policy_archive_and_per_id_evidence_are_bound(self):
        target = self.root / "inputs"
        shutil.copytree(build.INPUTS, target)
        for name in ("header-disposition.json", "header-cve-evidence.json",
                     "linux-libc-dev-files-amd64.json", "linux-libc-dev-archive-amd64.json"):
            path = target / name
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.subTest(name=name), self.assertRaises(ValueError):
                headers.load_policy(target, self.manifest["header_disposition_sha256"], "amd64", self.packages)
            path.write_bytes(original)
        for key, value in (("sha256", "0" * 64), ("version", "other"), ("architecture", "arm64"), ("size", 1)):
            packages = copy.deepcopy(self.packages)
            next(p for p in packages if p["name"] == "linux-libc-dev")[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                headers.load_policy(target, self.manifest["header_disposition_sha256"], "amd64", packages)

    def test_per_id_evidence_rejects_unreviewed_severity_values(self):
        target = self.root / "invalid-severity-inputs"
        shutil.copytree(build.INPUTS, target)
        review_path = target / "header-cve-evidence.json"
        review = json.loads(review_path.read_text())
        next(iter(review["records"].values()))["severity"] = "MEDIUM"
        review_path.write_text(json.dumps(review, indent=2, sort_keys=True) + "\n")
        policy_path = target / "header-disposition.json"
        policy = json.loads(policy_path.read_text())
        policy["review_evidence"] = headers.sha256(review_path)
        policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
        with self.assertRaisesRegex(ValueError, "unsupported reviewed severity"):
            headers.load_policy(target, headers.sha256(policy_path), "amd64", self.packages)

    def test_per_id_evidence_requires_non_empty_normal_patch_paths(self):
        target = self.root / "invalid-patch-paths"
        shutil.copytree(build.INPUTS, target)
        review_path = target / "header-cve-evidence.json"
        policy_path = target / "header-disposition.json"
        review = json.loads(review_path.read_text())
        policy = json.loads(policy_path.read_text())
        cases = (("no enumerated source path", lambda entry: entry.pop("paths")),
                 ("no enumerated source path", lambda entry: entry.update(paths=[])),
                 ("Non-normal", lambda entry: entry.update(
                     paths=["../drivers/net/xen-netback/netback.c"])),
                 ("Non-normal", lambda entry: entry.update(
                     paths=["/usr/include/linux/example.h"])),
                 ("repeats", lambda entry: entry.update(paths=[entry["paths"][0]] * 2)))
        for message, mutate in cases:
            changed = copy.deepcopy(review)
            mutate(changed["records"]["CVE-2026-100016"]["patches"][0])
            review_path.write_text(json.dumps(changed, indent=2, sort_keys=True) + "\n")
            changed_policy = copy.deepcopy(policy)
            changed_policy["review_evidence"] = headers.sha256(review_path)
            policy_path.write_text(json.dumps(changed_policy, indent=2, sort_keys=True) + "\n")
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                headers.load_policy(target, headers.sha256(policy_path), "amd64", self.packages)

    def test_unbatched_uapi_case_binds_every_stable_patch_and_its_paths(self):
        review = json.loads((build.INPUTS / "header-cve-evidence.json").read_text())
        record = review["records"]["CVE-2026-80668"]
        references = {reference.rsplit("/", 1)[-1] for reference in record["references"]}
        patches = {entry["url"].rsplit("/", 1)[-1].removesuffix(".patch")
                   for entry in record["patches"]}
        self.assertEqual(patches, references)
        for entry in record["patches"]:
            self.assertEqual(entry["paths"], record["files"])

    def test_new_cna_batch_is_exact_and_absent_from_both_arch_header_inventories(self):
        review = json.loads((build.INPUTS / "header-cve-evidence.json").read_text())
        inventories = {
            arch: {item["path"] for item in json.loads(
                (build.INPUTS / f"linux-libc-dev-files-{arch}.json").read_text())}
            for arch in ("amd64", "arm64")
        }
        for arch in ("amd64", "arm64"):
            packages = json.loads((build.INPUTS / f"native-{arch}.json").read_text())["packages"]
            policy, _, _, _ = headers.load_policy(
                build.INPUTS, self.manifest["header_disposition_sha256"], arch, packages)
            self.assertEqual(policy, self.policy)
            validate_new_header_review(review, policy, inventories)

        # Negative controls: neither an exported UAPI path nor an unreviewed
        # source path can silently enter the exact, finite CNA batch.
        for path in ("include/uapi/linux/example.h", "drivers/unknown/unreviewed.c"):
            changed = copy.deepcopy(review)
            changed["records"]["CVE-2026-99287"]["files"].append(path)
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "affected path"):
                validate_new_header_review(changed, self.policy, inventories)

        changed_patch = copy.deepcopy(review)
        changed_patch["records"]["CVE-2026-99287"]["patches"][0]["paths"].append(
            "include/uapi/linux/example.h")
        with self.assertRaisesRegex(ValueError, "UAPI-changing"):
            validate_new_header_review(changed_patch, self.policy, inventories)

        # Every referenced patch must enumerate at least one normal source path;
        # an empty or malformed list cannot pass the UAPI test vacuously.
        for paths, message in (([], "no enumerated source path"),
                               (["../drivers/net/xen-netback/netback.c"], "Non-normal"),
                               (["drivers/net/xen-netback/netback.c"] * 2, "repeats")):
            changed_paths = copy.deepcopy(review)
            changed_paths["records"]["CVE-2026-99287"]["patches"][0]["paths"] = paths
            with self.subTest(paths=paths), self.assertRaisesRegex(ValueError, message):
                validate_new_header_review(changed_paths, self.policy, inventories)

        # The fourth batch is checked against its own frozen path map, so an
        # extra unreviewed path cannot pass by being compared with itself.
        cve = next(iter(UNFIXED_HEADER_REVIEW_FILES))
        changed_unfixed = copy.deepcopy(review)
        changed_unfixed["records"][cve]["files"].append("drivers/unknown/unreviewed.c")
        with self.assertRaisesRegex(ValueError, "Unknown or changed Linux CNA affected path"):
            validate_new_header_review(changed_unfixed, self.policy, inventories)

    def mutated_inputs(self, name, mutate):
        target = self.root / name
        shutil.copytree(build.INPUTS, target)
        review_path = target / "header-cve-evidence.json"
        policy_path = target / "header-disposition.json"
        review = json.loads(review_path.read_text())
        mutate(review)
        review_path.write_text(json.dumps(review, indent=2, sort_keys=True) + "\n")
        policy = json.loads(policy_path.read_text())
        policy["review_evidence"] = headers.sha256(review_path)
        policy_path.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
        return target, headers.sha256(policy_path)

    def both_inventories(self):
        return {arch: {item["path"] for item in json.loads(
            (build.INPUTS / f"linux-libc-dev-files-{arch}.json").read_text())}
            for arch in ("amd64", "arm64")}

    def test_base_review_declares_the_original_385_findings(self):
        review = json.loads((build.INPUTS / "header-cve-evidence.json").read_text())
        base = review["base_review"]
        batched = {cve for batch in review["review_batches"] for cve in batch["finding_ids"]}
        self.assertEqual(base["finding_count"], 385)
        self.assertEqual(base["finding_ids"], sorted(set(review["records"]) - batched))
        self.assertFalse(set(base["finding_ids"]) & batched)
        self.assertEqual(base["severity_counts"], {"CRITICAL": 15, "HIGH": 370})
        self.assertEqual(base["review_receipt_sha256"], review["review_receipt_sha256"])
        self.assertIsNone(base["gate_artifacts"])

    def test_documentation_names_the_same_observed_cve_count_as_the_policy(self):
        """A stale count in the doc must fail, not silently disagree with policy."""
        qualification = re.sub(
            r"\s+", " ", (ROOT / "docs" / "OCI_TOOL_QUALIFICATION.md").read_text())
        claims = {int(count) for count in re.findall(r"(\d+) observed (?:CVEs|IDs)", qualification)}
        # A rewording must not make this check vacuous.
        self.assertTrue(claims, "Qualification doc no longer states an observed CVE count")
        self.assertEqual(len(claims), 1, "Qualification doc states conflicting observed CVE counts")
        documented = claims.pop()
        review = json.loads((build.INPUTS / "header-cve-evidence.json").read_text())
        counted = sum(unit["finding_count"]
                      for unit in (review["base_review"], *review["review_batches"]))
        self.assertEqual(documented, len(self.policy["cve_ids"]),
                         "Qualification doc observed CVE count differs from the finite policy")
        self.assertEqual(counted, documented,
                         "Reviewed base_review and batch counts do not sum to the documented count")

    def test_each_evidence_record_belongs_to_exactly_one_reviewed_unit(self):
        target, policy_sha = self.mutated_inputs("partition", lambda review: None)
        headers.load_policy(target, policy_sha, "amd64", self.packages)

        def drop(review):
            base = review["base_review"]
            base["finding_ids"].pop()
            base["finding_count"] -= 1

        def duplicate(review):
            base = review["base_review"]
            base["finding_ids"] = sorted(base["finding_ids"]
                                          + [review["review_batches"][0]["finding_ids"][0]])
            base["finding_count"] += 1

        def unreviewed(review):
            base = review["base_review"]
            base["finding_ids"] = sorted(base["finding_ids"] + ["CVE-2999-12345"])
            base["finding_count"] += 1

        def miscount(review):
            review["base_review"]["finding_count"] += 1

        for name, mutate, message in (("missing", drop, "not partitioned"),
                                      ("duplicate", duplicate, "not partitioned"),
                                      ("unreviewed", unreviewed, "unreviewed finding"),
                                      ("miscount", miscount, "finding count")):
            with self.subTest(name=name):
                target, policy_sha = self.mutated_inputs("partition-" + name, mutate)
                with self.assertRaisesRegex(ValueError, message):
                    headers.load_policy(target, policy_sha, "amd64", self.packages)

    def test_every_record_file_is_checked_against_both_arch_inventories(self):
        inventories = self.both_inventories()
        arm64_only = sorted(inventories["arm64"] - inventories["amd64"])[0]
        cases = (("amd64", sorted(inventories["amd64"])[0], "intersects an exported header"),
                 ("arm64", arm64_only, "intersects an exported header"),
                 ("uapi", "include/uapi/linux/example.h", "intersects an exported header"),
                 ("empty", (), "no enumerated affected source path"),
                 ("non-normal", "../drivers/net/example.c", "Non-normal"))
        for name, path, message in cases:
            def mutate(review, path=path):
                files = review["records"]["CVE-2022-50240"]["files"]
                review["records"]["CVE-2022-50240"]["files"] = list(path) if not path \
                    else files + [path]
            with self.subTest(name=name):
                target, policy_sha = self.mutated_inputs("files-" + name, mutate)
                with self.assertRaisesRegex(ValueError, message):
                    headers.load_policy(target, policy_sha, "amd64", self.packages)

        # The reviewed exception is scoped to one CVE and one exact path.
        target, policy_sha = self.mutated_inputs(
            "files-exception-scope",
            lambda review: review["records"]["CVE-2026-80668"]["files"].append(
                "include/uapi/linux/example.h"))
        with self.assertRaisesRegex(ValueError, "intersects an exported header"):
            headers.load_policy(target, policy_sha, "amd64", self.packages)

    def test_only_one_exported_path_exception_is_reviewed(self):
        review = json.loads((build.INPUTS / "header-cve-evidence.json").read_text())
        inventories = self.both_inventories()
        self.assertEqual(headers.EXPORTED_PATH_EXCEPTIONS, {"CVE-2026-80668": frozenset(
            {"include/uapi/linux/netfilter/nf_conntrack_common.h"})})
        cve, paths = next(iter(headers.EXPORTED_PATH_EXCEPTIONS.items()))
        self.assertEqual(set(paths), {"include/uapi/linux/netfilter/nf_conntrack_common.h"})
        self.assertIn(next(iter(paths)), review["records"][cve]["files"])
        self.assertEqual(
            sorted(name for name, record in review["records"].items()
                   if any(headers.exported_path_hit(path, inventories)
                          for path in record["files"])),
            [cve])

    def test_installed_exact_bytes_pass_and_changes_fail(self):
        path, files, owned, dirs = self.installed_fixture()
        result = headers.verify_installed(self.root, files, owned, dirs)
        self.assertTrue(result["exported_conntrack"]["kernel_guard_absent"])
        original = path.read_bytes()
        path.write_bytes(original.replace(b"1", b"2"))
        with self.assertRaises(ValueError):
            headers.verify_installed(self.root, files, owned, dirs)
        path.write_bytes(original)
        for mode in (0o755, 0o666):
            path.chmod(mode)
            with self.assertRaises(ValueError):
                headers.verify_installed(self.root, files, owned, dirs)

    def test_installed_file_ownership_must_match_manifest(self):
        _, files, owned, dirs = self.installed_fixture()
        for field in ("uid", "gid"):
            altered = copy.deepcopy(files)
            altered[0][field] = 0 if files[0][field] else 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "owner"):
                headers.verify_installed(self.root, altered, owned, dirs)

    def test_installed_directory_ownership_and_permissions_must_match(self):
        _, files, owned, dirs = self.installed_fixture()
        for index, directory in enumerate(dirs):
            for field in ("uid", "gid", "mode"):
                altered = copy.deepcopy(dirs)
                altered[index][field] = (directory[field] ^ 0o020) if field == "mode" else directory[field] + 1
                with self.subTest(path=directory["path"], field=field), self.assertRaisesRegex(ValueError, "directory"):
                    headers.verify_installed(self.root, files, owned, altered)

    def test_missing_extra_duplicate_and_symlink_installed_members_fail(self):
        path, files, owned, dirs = self.installed_fixture()
        extra = self.root / "extra.h"
        extra.write_text("extra")
        for paths in (owned[:-1], owned + ["/extra.h"], owned + [owned[-1]]):
            with self.assertRaises(ValueError):
                headers.verify_installed(self.root, files, paths, dirs)
        path.unlink()
        path.symlink_to(extra)
        with self.assertRaises(ValueError):
            headers.verify_installed(self.root, files, owned, dirs)

    def test_parent_symlink_and_non_normal_paths_fail(self):
        path, files, owned, dirs = self.installed_fixture()
        parent = path.parent
        parent.rename(parent.with_name("real"))
        parent.symlink_to(parent.with_name("real"), target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            headers.verify_installed(self.root, files, owned, dirs)
        for name in ("/tmp/file", "../file", "a/../file", "a//file", "a/./file", "a\\file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                headers.normal_path(name)

    def test_exported_header_rejects_kernel_branch_or_flag(self):
        for data in (b"#define _NF_CONNTRACK_COMMON_H\n#ifdef __KERNEL__",
                     b"#define _NF_CONNTRACK_COMMON_H\n#define NF_CT_EXPECT_DEAD 8", b"wrong"):
            with self.assertRaises(ValueError):
                headers.verify_exported_conntrack(data)

    def test_tar_special_duplicate_and_executable_payloads_fail(self):
        for kind, mode, payload, repeat in ((tarfile.SYMTYPE, 0o644, b"", 1),
                                           (tarfile.LNKTYPE, 0o644, b"", 1),
                                           (tarfile.FIFOTYPE, 0o644, b"", 1),
                                           (tarfile.REGTYPE, 0o755, b"text", 1),
                                           (tarfile.REGTYPE, 0o644, b"\x7fELFdata", 1),
                                           (tarfile.REGTYPE, 0o644, b"text", 2)):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode="w") as tf:
                for _ in range(repeat):
                    member = tarfile.TarInfo("usr/include/fixture.h")
                    member.type, member.mode, member.size = kind, mode, len(payload)
                    tf.addfile(member, io.BytesIO(payload))
            archive_bytes = stream.getvalue()
            with self.subTest(kind=kind, mode=mode, repeat=repeat), self.assertRaises(ValueError):
                headers.tar_inventory(archive_bytes)

    def test_archive_hash_is_checked_before_decompression(self):
        path = self.root / "fake.deb"
        path.write_bytes(b"untrusted")
        metadata = {"size": path.stat().st_size, "sha256": "0" * 64}
        with patch.object(headers.subprocess, "run") as command, self.assertRaises(ValueError):
            headers.inspect_deb(path, metadata)
        command.assert_not_called()

    def test_control_script_cannot_be_omitted_from_archive_audit(self):
        path = self.root / "fake.deb"
        data = b"!<arch>\n"
        for name, content in (("debian-binary", b"2.0\n"), ("control.tar.zst", b"00"), ("data.tar.zst", b"00")):
            record = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n".encode()
            self.assertEqual(len(record), 60)
            data += record + content
        path.write_bytes(data)
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for name in ("control", "md5sums", "postinst"):
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                archive.addfile(member, io.BytesIO(b""))
        command_result = subprocess.CompletedProcess([], 0, stdout=stream.getvalue())
        metadata = {"size": len(data), "sha256": headers.sha256(path)}
        with patch.object(headers.subprocess, "run", return_value=command_result), \
                self.assertRaisesRegex(ValueError, "control script"):
            headers.inspect_deb(path, metadata)


    def hardening_fixture(self):
        self.root.chmod(0o755)
        package_dir = self.root / "usr/share/doc/linux-libc-dev"
        package_dir.mkdir(parents=True)
        files = []
        for name in ("changelog.Debian.gz", "copyright"):
            path = package_dir / name
            path.write_bytes(name.encode())
            files.append({"path": path.relative_to(self.root).as_posix(), "size": path.stat().st_size,
                          "sha256": headers.sha256(path), "mode": 0o644,
                          "uid": path.stat().st_uid, "gid": path.stat().st_gid})
            path.chmod(0o777)
        dirs = []
        for name in (".", "usr", "usr/share", "usr/share/doc", "usr/share/doc/linux-libc-dev"):
            path = self.root / name
            path.chmod(0o755 if name in (".", "usr") else 0o777)
            dirs.append({"path": name, "uid": path.stat().st_uid, "gid": path.stat().st_gid, "mode": 0o755})
        return files, dirs

    def test_hardening_changes_exactly_five_paths_and_is_idempotent(self):
        files, dirs = self.hardening_fixture()
        neighbor = self.root / "usr/share/unrelated"
        neighbor.write_bytes(b"untouched")
        neighbor.chmod(0o777)
        actions = []
        headers.harden_hosted_metadata(self.root, files, dirs, actions)
        expected = {f["path"] for f in files} | {d["path"] for d in dirs if d["path"] not in (".", "usr")}
        self.assertEqual({a["path"] for a in actions if a["changed"]}, expected)
        self.assertEqual(stat.S_IMODE(neighbor.stat().st_mode), 0o777)
        self.assertEqual(neighbor.read_bytes(), b"untouched")
        again = []
        headers.harden_hosted_metadata(self.root, files, dirs, again)
        self.assertFalse(any(a["changed"] for a in again))

    def test_hardening_rejects_unreviewed_ancestor_modes(self):
        files, dirs = self.hardening_fixture()
        for name, mode in ((".", 0o777), ("usr", 0o777), ("usr/share", 0o775)):
            path = self.root / name
            original = stat.S_IMODE(path.stat().st_mode)
            path.chmod(mode)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "starting mode"):
                headers.harden_hosted_metadata(self.root, files, dirs, [])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
            path.chmod(original)

    def test_hardening_rejects_wrong_owner_and_doc_bytes_before_chmod(self):
        files, dirs = self.hardening_fixture()
        for field in ("uid", "gid"):
            wrong = copy.deepcopy(dirs)
            next(d for d in wrong if d["path"] == "usr/share")[field] += 1
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "ownership"):
                headers.harden_hosted_metadata(self.root, files, wrong, [])
            self.assertEqual(stat.S_IMODE((self.root / "usr/share").stat().st_mode), 0o777)
        notice = self.root / files[0]["path"]
        notice.write_bytes(b"x" * files[0]["size"])
        with self.assertRaisesRegex(ValueError, "bytes"):
            headers.harden_hosted_metadata(self.root, files, dirs, [])
        self.assertEqual(stat.S_IMODE(notice.stat().st_mode), 0o777)

    def test_hardening_never_follows_substituted_directory(self):
        files, dirs = self.hardening_fixture()
        path = self.root / "usr/share"
        moved = self.root / "moved"
        path.rename(moved)
        path.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(OSError):
            headers.harden_hosted_metadata(self.root, files, dirs, [])
        self.assertEqual(stat.S_IMODE(moved.stat().st_mode), 0o777)

    def test_hardening_rejects_hardlinked_notice_without_changing_alias(self):
        files, dirs = self.hardening_fixture()
        notice = self.root / files[0]["path"]
        alias = self.root / "outside-notice-alias"
        os.link(notice, alias)
        self.assertEqual(notice.stat().st_nlink, 2)
        with self.assertRaisesRegex(ValueError, "hard link"):
            headers.harden_hosted_metadata(self.root, files, dirs, [])
        self.assertEqual(stat.S_IMODE(alias.stat().st_mode), 0o777)
        self.assertEqual(stat.S_IMODE(notice.stat().st_mode), 0o777)

    def test_hardening_rejects_link_count_drift_during_chmod(self):
        files, dirs = self.hardening_fixture()
        notice = self.root / files[0]["path"]
        alias = self.root / "concurrent-alias"
        original_fchmod = os.fchmod

        def link_during_chmod(fd, mode):
            if mode == 0o644 and not alias.exists():
                os.link(notice, alias)
            original_fchmod(fd, mode)

        actions = []
        with patch.object(headers.os, "fchmod", side_effect=link_during_chmod), \
                self.assertRaisesRegex(ValueError, "hard link appeared during"):
            headers.harden_hosted_metadata(self.root, files, dirs, actions)
        self.assertEqual(notice.stat().st_nlink, 2)
        self.assertTrue(actions[-1]["changed"])
        self.assertNotIn("after_mode", actions[-1])

    def test_hardening_uses_verified_fd_if_file_path_is_replaced(self):
        files, dirs = self.hardening_fixture()
        notice = self.root / files[0]["path"]
        outside = self.root / "outside"
        outside.write_bytes(b"must not chmod")
        outside.chmod(0o777)
        original_fchmod = os.fchmod
        replaced = False

        def replace_then_chmod(fd, mode):
            nonlocal replaced
            if mode == 0o644 and not replaced:
                notice.rename(notice.with_name("original"))
                notice.symlink_to(outside)
                replaced = True
            original_fchmod(fd, mode)

        with patch.object(headers.os, "fchmod", side_effect=replace_then_chmod):
            headers.harden_hosted_metadata(self.root, files, dirs, [])
        self.assertTrue(replaced)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o777)
        self.assertEqual(outside.read_bytes(), b"must not chmod")
        owned = ["/" + entry["path"] for entry in [*dirs, *files]]
        with self.assertRaisesRegex(ValueError, "Unexpected installed header payload"):
            headers.verify_installed(self.root, files, owned, dirs)


if __name__ == "__main__":
    unittest.main()
