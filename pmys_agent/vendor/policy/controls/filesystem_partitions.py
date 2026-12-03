import os


def check_var_is_separate_partition(username, parameters):
    try:
        if os.stat("/var").st_dev != os.stat("/").st_dev:
            return (True, "Uyumlu: /var dizini ayrı bir bölümde.")
        else:
            return (
                False,
                "Uyumsuz: /var dizini ayrı bir bölümde değil. Manuel müdahale gereklidir.",
            )
    except Exception as e:
        return (False, f"/var kontrol edilirken hata: {e}")


def check_home_is_separate_partition(username, parameters):
    try:
        if os.stat("/home").st_dev != os.stat("/").st_dev:
            return (True, "Uyumlu: /home dizini ayrı bir bölümde.")
        else:
            return (
                False,
                "Uyumsuz: /home dizini ayrı bir bölümde değil. Manuel müdahale gereklidir.",
            )
    except Exception as e:
        return (False, f"/home kontrol edilirken hata: {e}")
