/* Logic-level unit tests for src/cred.c.
 *
 * The module is #included so every helper is exercised directly.  It links
 * against tests/unit/stubs.c for g_cfg/g_state and the syscall gate; a thin
 * wrapper around the stub gate adds fstat so fake_fchown's fd check can be
 * driven both ways.  No rootfs, no privileges, no Android dependencies.
 */
#include "unit.h"
#include "stubs.h"

#include <stdint.h>
#include <string.h>

#include "../../src/cred.c"

static fp_gate_t base_gate;

/* Small fd -> stat table for the fstat wrapper. */
struct CredFd {
    int fd;
    int ok;
    unsigned long dev;
    unsigned long ino;
    unsigned int mode;
};
static struct CredFd cred_fds[8];

static void cred_fd_reset(void)
{
    memset(cred_fds, 0, sizeof(cred_fds));
}
static void cred_fd_set(int slot, int fd, int ok, unsigned long dev,
                        unsigned long ino, unsigned int mode)
{
    cred_fds[slot].fd = fd;
    cred_fds[slot].ok = ok;
    cred_fds[slot].dev = dev;
    cred_fds[slot].ino = ino;
    cred_fds[slot].mode = mode;
}

static long cred_gate(long a0, long a1, long a2, long a3, long a4, long a5,
                      long nr)
{
    if (nr == FP_NR_fstat) {
        for (size_t i = 0; i < sizeof(cred_fds) / sizeof(cred_fds[0]); i++) {
            if (!cred_fds[i].fd && !cred_fds[i].ok && cred_fds[i].ino == 0 &&
                cred_fds[i].dev == 0)
                continue;
            if (cred_fds[i].fd != (int)a0)
                continue;
            if (!cred_fds[i].ok)
                return -FP_ENOENT;
            struct fp_stat st;
            memset(&st, 0, sizeof(st));
            st.st_dev = cred_fds[i].dev;
            st.st_ino = cred_fds[i].ino;
            st.st_mode = cred_fds[i].mode;
            memcpy((void *)a1, &st, sizeof(st));
            return 0;
        }
        return -FP_EBADF;
    }
    return base_gate(a0, a1, a2, a3, a4, a5, nr);
}

static void setup(void)
{
    if (!base_gate) {
        base_gate = g_fp_gate;
        g_fp_gate = cred_gate;
    }
    stubs_reset_cfg();
    cred_fd_reset();
}

static void set_uid_ids(uint32_t uid, uint32_t euid, uint32_t suid,
                        uint32_t fsuid)
{
    g_state.uid = uid;
    g_state.euid = euid;
    g_state.suid = suid;
    g_state.fsuid = fsuid;
}

static void set_gid_ids(uint32_t gid, uint32_t egid, uint32_t sgid,
                        uint32_t fsgid)
{
    g_state.gid = gid;
    g_state.egid = egid;
    g_state.sgid = sgid;
    g_state.fsgid = fsgid;
}

static void t_owner_map(void)
{
    CASE("owner-map");
    setup();
    g_cfg->real_uid = 1000;
    g_cfg->target_uid = 2000;
    g_cfg->real_gid = 100;
    g_cfg->target_gid = 200;

    g_cfg->fake_id0 = 0;
    EXPECT(guest_owner_uid(1000) == 1000);
    EXPECT(guest_owner_uid(0) == 0);
    EXPECT(guest_owner_gid(100) == 100);

    g_cfg->fake_id0 = 1;
    EXPECT(guest_owner_uid(1000) == 2000);  /* real_uid maps to target_uid */
    EXPECT(guest_owner_uid(1001) == 1001);  /* other owners untouched */
    EXPECT(guest_owner_uid(0) == 0);
    EXPECT(guest_owner_gid(100) == 200);
    EXPECT(guest_owner_gid(101) == 101);
    EXPECT(guest_owner_gid(0) == 0);
    ENDCASE();
}

static void t_setuid(void)
{
    CASE("setuid");
    setup();

    /* 0xffffffff is EINVAL before any privilege check. */
    set_uid_ids(10, 0, 20, 30);
    EXPECT(fake_setuid(-1) == -FP_EINVAL);
    EXPECT(g_state.uid == 10 && g_state.euid == 0 && g_state.suid == 20 &&
           g_state.fsuid == 30);

    /* Privileged setuid updates all four uid slots. */
    set_uid_ids(10, 0, 20, 30);
    EXPECT(fake_setuid(777) == 0);
    EXPECT(g_state.uid == 777);
    EXPECT(g_state.euid == 777);
    EXPECT(g_state.suid == 777);
    EXPECT(g_state.fsuid == 777);
    EXPECT(g_state.gid == 0);

    /* Unprivileged setuid may only switch to real or saved uid, and only
     * effective/fs uid change. */
    set_uid_ids(500, 1000, 700, 500);
    EXPECT(fake_setuid(600) == -FP_EPERM);
    EXPECT(g_state.uid == 500 && g_state.euid == 1000 && g_state.suid == 700 &&
           g_state.fsuid == 500);
    EXPECT(fake_setuid(500) == 0); /* equals real uid */
    EXPECT(g_state.uid == 500);
    EXPECT(g_state.euid == 500);
    EXPECT(g_state.fsuid == 500);
    EXPECT(g_state.suid == 700); /* unchanged */
    set_uid_ids(500, 1000, 700, 500);
    EXPECT(fake_setuid(700) == 0); /* equals saved uid */
    EXPECT(g_state.uid == 500);
    EXPECT(g_state.euid == 700);
    EXPECT(g_state.fsuid == 700);
    EXPECT(g_state.suid == 700); /* unchanged */
    ENDCASE();
}

static void t_setgid(void)
{
    CASE("setgid");
    setup();

    set_gid_ids(10, 20, 30, 40);
    g_state.euid = 0;
    EXPECT(fake_setgid(-1) == -FP_EINVAL);
    EXPECT(g_state.gid == 10 && g_state.egid == 20 && g_state.sgid == 30 &&
           g_state.fsgid == 40);

    set_gid_ids(10, 20, 30, 40);
    g_state.euid = 0;
    EXPECT(fake_setgid(999) == 0);
    EXPECT(g_state.gid == 999 && g_state.egid == 999 &&
           g_state.sgid == 999 && g_state.fsgid == 999);

    /* Privilege is gated by euid == 0, not egid. */
    set_gid_ids(100, 200, 300, 400);
    g_state.euid = 0;
    EXPECT(fake_setgid(123) == 0);
    EXPECT(g_state.gid == 123 && g_state.egid == 123 &&
           g_state.sgid == 123 && g_state.fsgid == 123);

    set_gid_ids(100, 200, 300, 400);
    g_state.euid = 1000;
    EXPECT(fake_setgid(999) == -FP_EPERM);
    EXPECT(g_state.gid == 100 && g_state.egid == 200 &&
           g_state.sgid == 300 && g_state.fsgid == 400);
    EXPECT(fake_setgid(300) == 0); /* saved gid allowed */
    EXPECT(g_state.gid == 100);
    EXPECT(g_state.egid == 300);
    EXPECT(g_state.fsgid == 300);
    EXPECT(g_state.sgid == 300);
    ENDCASE();
}

static void t_setreuid(void)
{
    CASE("setreuid");
    setup();

    /* Privileged swap updates uid/euid/fsuid and saves euid. */
    set_uid_ids(1000, 0, 50, 60);
    EXPECT(fake_setreuid(300, 400) == 0);
    EXPECT(g_state.uid == 300);
    EXPECT(g_state.euid == 400);
    EXPECT(g_state.fsuid == 400);
    EXPECT(g_state.suid == 400); /* ru != -1 saves the new euid */
    EXPECT(g_state.gid == 0);

    /* -1 keeps each id unchanged; suid untouched when eu == old uid. */
    set_uid_ids(1000, 1000, 555, 1000);
    EXPECT(fake_setreuid(-1, 1000) == 0);
    EXPECT(g_state.uid == 1000);
    EXPECT(g_state.euid == 1000);
    EXPECT(g_state.fsuid == 1000);
    EXPECT(g_state.suid == 555);

    /* eu change with ru == -1 updates suid only if eu != old uid. */
    set_uid_ids(1000, 1000, 555, 1000);
    EXPECT(fake_setreuid(-1, 700) == -FP_EPERM); /* unprivileged & 700 absent */
    set_uid_ids(1000, 0, 555, 0);                /* privileged */
    EXPECT(fake_setreuid(-1, 400) == 0);
    EXPECT(g_state.uid == 1000);
    EXPECT(g_state.euid == 400);
    EXPECT(g_state.fsuid == 400);
    EXPECT(g_state.suid == 400);

    /* Both -1 is a no-op. */
    set_uid_ids(11, 0, 22, 33);
    EXPECT(fake_setreuid(-1, -1) == 0);
    EXPECT(g_state.uid == 11 && g_state.euid == 0 && g_state.suid == 22 &&
           g_state.fsuid == 33);

    /* Unprivileged guard checks both requested ids against {uid,euid,suid}. */
    set_uid_ids(100, 200, 300, 200);
    EXPECT(fake_setreuid(400, 200) == -FP_EPERM);
    EXPECT(fake_setreuid(200, 500) == -FP_EPERM);
    set_uid_ids(100, 200, 300, 200);
    EXPECT(fake_setreuid(100, 300) == 0);
    EXPECT(g_state.uid == 100);
    EXPECT(g_state.euid == 300);
    EXPECT(g_state.fsuid == 300);
    EXPECT(g_state.suid == 300); /* ru != -1 */
    ENDCASE();
}

static void t_setregid(void)
{
    CASE("setregid");
    setup();

    set_gid_ids(1000, 2000, 3000, 2000);
    g_state.euid = 0;
    EXPECT(fake_setregid(400, 500) == 0);
    EXPECT(g_state.gid == 400);
    EXPECT(g_state.egid == 500);
    EXPECT(g_state.fsgid == 500);
    EXPECT(g_state.sgid == 500);

    /* Unprivileged guard uses euid (and gid set), not egid. */
    set_gid_ids(100, 200, 300, 200);
    g_state.euid = 1000;
    EXPECT(fake_setregid(400, 200) == -FP_EPERM);
    EXPECT(fake_setregid(-1, 400) == -FP_EPERM);
    set_gid_ids(100, 200, 300, 200);
    g_state.euid = 1000;
    EXPECT(fake_setregid(-1, 300) == 0);
    EXPECT(g_state.gid == 100);
    EXPECT(g_state.egid == 300);
    EXPECT(g_state.fsgid == 300);
    EXPECT(g_state.sgid == 300); /* eu != old_gid (300 != 200) */

    /* Same id as old_gid leaves saved gid alone. */
    set_gid_ids(200, 100, 333, 100);
    g_state.euid = 0;
    EXPECT(fake_setregid(-1, 200) == 0);
    EXPECT(g_state.egid == 200);
    EXPECT(g_state.fsgid == 200);
    EXPECT(g_state.sgid == 333);
    ENDCASE();
}

static void t_setresuid(void)
{
    CASE("setresuid");
    setup();

    set_uid_ids(10, 0, 20, 30);
    EXPECT(fake_setresuid(100, 200, 300) == 0);
    EXPECT(g_state.uid == 100);
    EXPECT(g_state.euid == 200);
    EXPECT(g_state.fsuid == 200);
    EXPECT(g_state.suid == 300);

    /* Unchanged fields via -1, including fsuid when euid is -1. */
    set_uid_ids(100, 200, 300, 250);
    EXPECT(fake_setresuid(-1, -1, 400) == -FP_EPERM);
    EXPECT(fake_setresuid(-1, -1, 100) == 0);
    EXPECT(g_state.uid == 100 && g_state.euid == 200 &&
           g_state.fsuid == 250 && g_state.suid == 100);

    /* Unprivileged requests are validated against the whole set. */
    set_uid_ids(100, 200, 300, 250);
    EXPECT(fake_setresuid(400, -1, -1) == -FP_EPERM);
    EXPECT(fake_setresuid(-1, 400, -1) == -FP_EPERM);
    EXPECT(fake_setresuid(-1, -1, 400) == -FP_EPERM);
    set_uid_ids(100, 200, 300, 250);
    EXPECT(fake_setresuid(300, -1, 100) == 0);
    EXPECT(g_state.uid == 300);
    EXPECT(g_state.euid == 200);
    EXPECT(g_state.fsuid == 250); /* euid unchanged -> fsuid unchanged */
    EXPECT(g_state.suid == 100);

    /* Setting euid via resuid updates fsuid. */
    set_uid_ids(100, 200, 300, 250);
    EXPECT(fake_setresuid(-1, 300, -1) == 0);
    EXPECT(g_state.euid == 300);
    EXPECT(g_state.fsuid == 300);
    ENDCASE();
}

static void t_setresgid(void)
{
    CASE("setresgid");
    setup();

    set_gid_ids(10, 20, 30, 40);
    g_state.euid = 0;
    EXPECT(fake_setresgid(100, 200, 300) == 0);
    EXPECT(g_state.gid == 100 && g_state.egid == 200 &&
           g_state.fsgid == 200 && g_state.sgid == 300);

    set_gid_ids(100, 200, 300, 250);
    g_state.euid = 1000;
    EXPECT(fake_setresgid(400, -1, -1) == -FP_EPERM);
    EXPECT(fake_setresgid(-1, 400, -1) == -FP_EPERM);
    EXPECT(fake_setresgid(-1, -1, 400) == -FP_EPERM);
    set_gid_ids(100, 200, 300, 250);
    g_state.euid = 1000;
    EXPECT(fake_setresgid(-1, -1, 100) == 0);
    EXPECT(g_state.gid == 100 && g_state.egid == 200 &&
           g_state.fsgid == 250 && g_state.sgid == 100);
    ENDCASE();
}

static void t_setfsuid_gid(void)
{
    CASE("setfsuid-setfsgid");
    setup();

    set_uid_ids(100, 0, 300, 250);
    EXPECT(fake_setfsuid(999) == 250);
    EXPECT(g_state.fsuid == 999); /* privileged */
    EXPECT(fake_setfsuid(-1) == 999);
    EXPECT(g_state.fsuid == 999); /* sentinel no-op */
    EXPECT(fake_setfsuid(999) == 999);
    EXPECT(g_state.fsuid == 999);

    set_uid_ids(100, 200, 300, 250);
    EXPECT(fake_setfsuid(400) == 250);
    EXPECT(g_state.fsuid == 250); /* unprivileged & 400 not in set */
    EXPECT(fake_setfsuid(100) == 250);
    EXPECT(g_state.fsuid == 100);
    EXPECT(fake_setfsuid(100) == 100); /* already current */
    EXPECT(g_state.fsuid == 100);

    set_gid_ids(100, 200, 300, 250);
    g_state.euid = 0;
    EXPECT(fake_setfsgid(999) == 250);
    EXPECT(g_state.fsgid == 999);
    EXPECT(fake_setfsgid(-1) == 999);
    EXPECT(g_state.fsgid == 999);

    set_gid_ids(100, 200, 300, 250);
    g_state.euid = 1000;
    EXPECT(fake_setfsgid(400) == 250);
    EXPECT(g_state.fsgid == 250);
    EXPECT(fake_setfsgid(300) == 250);
    EXPECT(g_state.fsgid == 300);
    ENDCASE();
}

static void t_setgroups_fchown(void)
{
    CASE("setgroups-fchown");
    setup();

    g_state.euid = 0;
    EXPECT(fake_setgroups() == 0);
    g_state.euid = 1;
    EXPECT(fake_setgroups() == -FP_EPERM);

    cred_fd_set(0, 42, 1, 7, 8, FP_S_IFREG | 0600);
    EXPECT(fake_fchown(42) == 0);
    EXPECT(fake_fchown(43) == -FP_EBADF);
    cred_fd_set(1, 44, 0, 0, 0, 0);
    EXPECT(fake_fchown(44) == -FP_EBADF);
    EXPECT(fake_fchown(-1) == -FP_EBADF);
    ENDCASE();
}

int main(void)
{
    t_owner_map();
    t_setuid();
    t_setgid();
    t_setreuid();
    t_setregid();
    t_setresuid();
    t_setresgid();
    t_setfsuid_gid();
    t_setgroups_fchown();
    SUMMARY("cred");
}
