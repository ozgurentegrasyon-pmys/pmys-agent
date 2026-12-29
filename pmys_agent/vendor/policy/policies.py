from ..ai.policies import auto_lock_screen
from ..ai.utils import get_desktop_env
from .xfce_timeout import apply_xfce_timeout
from . import access_rules, file_history, mount_policy
from .controls import (
    hardening,
    apparmor,
    client_services,
    filesystem_partitions,
    job_schedulers,
    package_management,
    pam,
    ssh_configure,
    time_synchronization,
    user_account,
)


def screen_timeout(username, parameters, history=None, owner=None, previous=False):
    if get_desktop_env() == "xfce":
        return apply_xfce_timeout(
            username, int(parameters.get("minute", 10)), history, owner, previous
        )
    if not username:
        from ..ai.utils import get_logged_in_user

        username = get_logged_in_user()
    return auto_lock_screen(username, {"time": parameters.get("minute", 10)})


SUPPORTED = {
    "apply_screensaver_timeout": screen_timeout,
    "apply_timesyncd_service": time_synchronization.apply_timesyncd_service,
    "apply_timesync_service": time_synchronization.apply_timesync_service,
    "apply_umask": file_history.profile_rule,
    "apply_root_umask": file_history.profile_rule,
    "apply_ensure_shell_timeout": file_history.profile_rule,
    "enforce_file_permissions": access_rules.enforce_file_permissions,
    "enforce_mount_option": mount_policy.enforce_mount_option,
    "check_shared_directory_permissions": access_rules.check_shared_directory_permissions,
}


SUPPORTED.update(
    {
        "apply_cron_service_policy": job_schedulers.apply_cron_service_policy,
        "apply_crontab_file_authorities": job_schedulers.apply_crontab_file_authorities,
        "apply_cron_hourly_permissions": job_schedulers.apply_cron_hourly_permissions,
        "apply_cron_daily_authorities": job_schedulers.apply_cron_daily_authorities,
        "apply_cron_weekly_permissions": job_schedulers.apply_cron_weekly_permissions,
        "apply_cron_monthly_permissions": job_schedulers.apply_cron_monthly_permissions,
        "apply_cron_d_permissions": job_schedulers.apply_cron_d_permissions,
        "apply_crontab_restriction": job_schedulers.apply_crontab_restriction,
        "apply_sshd_config_permissions": ssh_configure.apply_sshd_config_permissions,
        "apply_ssh_private_host_key_permissions": ssh_configure.apply_ssh_private_host_key_permissions,
        "apply_ssh_public_host_key_permissions": ssh_configure.apply_ssh_public_host_key_permissions,
        "apply_sshd_access": ssh_configure.apply_sshd_access,
        "apply_sshd_ciphers": ssh_configure.apply_sshd_ciphers,
        "apply_ssh_client_alive": ssh_configure.apply_ssh_client_alive,
        "apply_sshd_disableforwarding": ssh_configure.apply_sshd_disableforwarding,
        "apply_sshd_gssapiauthentication": ssh_configure.apply_sshd_gssapiauthentication,
        "apply_sshd_hostbasedauthentication": ssh_configure.apply_sshd_hostbasedauthentication,
        "apply_sshd_ignorerhosts": ssh_configure.apply_sshd_ignorerhosts,
        "apply_sshd_kexalgorithms": ssh_configure.apply_sshd_kexalgorithms,
        "apply_sshd_logingracetime": ssh_configure.apply_sshd_logingracetime,
        "apply_sshd_loglevel": ssh_configure.apply_sshd_loglevel,
        "apply_sshd_macs": ssh_configure.apply_sshd_macs,
        "apply_sshd_maxauthtries": ssh_configure.apply_sshd_maxauthtries,
        "apply_sshd_maxsessions": ssh_configure.apply_sshd_maxsessions,
        "apply_sshd_maxstartups": ssh_configure.apply_sshd_maxstartups,
        "apply_sshd_permitemptypasswords": ssh_configure.apply_sshd_permitemptypasswords,
        "apply_sshd_permitrootlogin": ssh_configure.apply_sshd_permitrootlogin,
        "apply_sshd_permit_user_environment": ssh_configure.apply_sshd_permit_user_environment,
        "apply_sshd_usepam": ssh_configure.apply_sshd_usepam,
        "apply_ssh_key_authentication": ssh_configure.apply_ssh_key_authentication,
        "apply_ssh_port_change": ssh_configure.apply_ssh_port_change,
        "apply_sshd_banner": ssh_configure.apply_sshd_banner,
        "apply_libpam_runtime": pam.apply_libpam_runtime,
        "apply_libpam_modules": pam.apply_libpam_modules,
        "apply_libpam_pwquality": pam.apply_libpam_pwquality,
        "apply_pam_unix_enabled": pam.apply_pam_unix_enabled,
        "apply_pam_faillock": pam.apply_pam_faillock,
        "apply_pam_pwquality": pam.apply_pam_pwquality,
        "apply_pwhistory": pam.apply_pwhistory,
        "apply_root_account_lock": pam.apply_root_account_lock,
        "apply_pw_complexity": pam.apply_pw_complexity,
        "apply_maxrepeat": pam.apply_maxrepeat,
        "apply_maxsequence": pam.apply_maxsequence,
        "apply_dictcheck": pam.apply_dictcheck,
        "apply_enforcing": pam.apply_enforcing,
        "apply_enforce_for_root": pam.apply_enforce_for_root,
        "apply_password_history_remember": pam.apply_password_history_remember,
        "apply_password_history_enforce_for_root": pam.apply_password_history_enforce_for_root,
        "apply_password_history_use_authtok": pam.apply_password_history_use_authtok,
        "apply_pam_unix_nullok": pam.apply_pam_unix_nullok,
        "apply_pam_unix_strong_hash": pam.apply_pam_unix_strong_hash,
        "apply_pam_unix_use_authtok": pam.apply_pam_unix_use_authtok,
        "ensure_apparmor_is_installed_and_active": apparmor.ensure_apparmor_is_installed_and_active,
        "ensure_no_apparmor_profiles_are_disabled": apparmor.ensure_no_apparmor_profiles_are_disabled,
        "set_apparmor_profiles_to_enforce": apparmor.set_apparmor_profiles_to_enforce,
        "apply_timesyncd_service_enabled": time_synchronization.apply_timesyncd_service_enabled,
        "apply_systemd_timesyncd_authorized_timeserver": time_synchronization.apply_systemd_timesyncd_authorized_timeserver,
        "apply_chrony_authorized_timeserver": time_synchronization.apply_chrony_authorized_timeserver,
        "apply_chrony_running_as_chrony": time_synchronization.apply_chrony_running_as_chrony,
        "check_home_is_separate_partition": filesystem_partitions.check_home_is_separate_partition,
        "check_var_is_separate_partition": filesystem_partitions.check_var_is_separate_partition,
        "audit_pending_updates": package_management.audit_pending_updates,
        "check_package_pinning": package_management.check_package_pinning,
        "check_required_software": package_management.check_required_software,
        "ensure_package_is_removed": client_services.ensure_package_is_removed,
        "apply_ensure_nologin_not_in_shells": user_account.apply_ensure_nologin_not_in_shells,
        "apply_password_hashing_algorithm": user_account.apply_password_hashing_algorithm,
    }
)

SUPPORTED.update(
    {
        "apply_auto_lock_screen": screen_timeout,
        "enforce_aslr_enabled": hardening.enable_aslr,
        "restrict_ptrace_scope": hardening.restrict_ptrace,
        "restrict_core_dumps": hardening.core_dumps,
        "configure_sysctl_parameter": hardening.network_kernel,
        "check_module_disabled": hardening.disable_module,
        "check_network_module_disabled": hardening.disable_module,
        "check_tmp_is_separate_partition": hardening.separate_tmp,
        "configure_message_of_the_day": hardening.banner("/etc/motd"),
        "configure_local_login_banner": hardening.banner("/etc/issue"),
        "configure_remote_login_banner": hardening.banner("/etc/issue.net"),
        "check_apparmor_installed": apparmor.ensure_apparmor_is_installed_and_active,
        "apply_failed_attempts_lockout": hardening.faillock("deny", 5),
        "apply_unlock_time": hardening.faillock("unlock_time", 900),
        "apply_min_password_length": hardening.pwquality("minlen", 14),
        "apply_pwquality_difok": hardening.pwquality("difok", 2),
    }
)


def usb_storage(username, parameters):
    return hardening.disable_module(username, {"module_name": "usb_storage"})


SUPPORTED.update(
    {
        "apply_password_expiration": hardening.age_policy(
            "-M", "max_days", 90, "/etc/login.defs", "PASS_MAX_DAYS"
        ),
        "apply_min_password_days": hardening.age_policy(
            "-m", "value", 1, "/etc/login.defs", "PASS_MIN_DAYS"
        ),
        "apply_password_warn_days": hardening.age_policy(
            "-W", "value", 7, "/etc/login.defs", "PASS_WARN_AGE"
        ),
        "apply_inactive_password_lock": hardening.age_policy(
            "-I", "max_inactive_days", 30, "/etc/default/useradd", "INACTIVE"
        ),
        "check_automount_block": client_services.check_automount_block,
        "ensure_autofs_is_not_in_use": client_services.check_automount_block,
        "check_usb_access": usb_storage,
        "disable_bluetooth_service": hardening.bluetooth_off,
        "check_ipv6_status": hardening.ipv6(True),
        "ensure_ipv6_disabled": hardening.ipv6(False),
        "harden_bootloader_permissions": hardening.boot_permissions,
        "audit_gpg_keys": package_management.audit_gpg_keys,
    }
)
