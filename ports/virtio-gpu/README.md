# virtio-gpu / GEM dumb port (run-648)

Reference: linux-ref v7.4-rc3 `virtgpu_gem.c`
(`virtio_gpu_mode_dumb_create`), `virtgpu_plane.c`
(`virtio_gpu_translate_format`), `include/uapi/linux/virtio_gpu.h`
(command layouts), `include/uapi/drm/drm_mode.h` (dumb/fb_cmd2).
`drm_gem_ref.c` transcribes the pure model; `wrappers.c` digests a
PRNG sequence over dumb geometry, format mapping and command
encoding; the Rust port mirrors `klib::drm_gem`. `verify-all.sh`
runs host selftest + rust-anything record/diff/gate.

run-661 extends the harness with `wrap_drm_auth_seq`: the DRM
master/auth + per-file GEM handle model transcribed from
drm_auth.c / drm_ioctl.c (drm_ioctl_permit) / drm_file.c /
drm_gem.c (object_idr), mirroring `klib::drm_auth`.
