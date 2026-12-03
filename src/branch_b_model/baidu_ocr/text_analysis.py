"""Transparent, rule-based phishing-text indicators from OCR output."""

import re


DEFAULT_KEYWORDS = {
    "credential": [
        # English
        "login", "log in", "sign in", "password", "username", "user name",
        # Arabic
        "كلمة المرور", "تسجيل الدخول", "اسم المستخدم",
        # Spanish
        "iniciar sesión", "contraseña", "usuario",
        # French
        "connexion", "mot de passe", "nom d'utilisateur",
        # Portuguese
        "entrar", "senha", "nome de usuário",
        # German
        "anmelden", "passwort", "benutzername",
        # Indonesian
        "masuk", "kata sandi",
        # Russian
        "войти", "пароль", "имя пользователя",
        # Turkish
        "giriş yap", "şifre", "kullanıcı adı",
        # Japanese
        "ログイン", "パスワード",
        # Korean
        "로그인", "비밀번호",
        # Chinese
        "登录", "密码",
    ],

    "verification": [
        "verify", "verification", "confirm", "confirmation",
        "authenticate", "otp", "one-time password", "security code",
        "تحقق", "تأكيد", "رمز التحقق",
        "verificar", "confirmar", "código de verificación",
        "vérifier", "confirmer", "code de vérification",
        "verificar", "confirmar", "código de segurança",
        "verifizieren", "bestätigen", "sicherheitscode",
        "verifikasi", "kode keamanan",
        "подтвердить", "проверка", "код подтверждения",
        "doğrula", "onayla", "güvenlik kodu",
        "認証", "確認コード",
        "인증", "인증 코드",
        "验证", "验证码",
    ],

    "financial": [
        "bank", "banking", "credit card", "debit card", "payment",
        "wallet", "account balance",
        "بنك", "بطاقة", "الدفع", "حساب",
        "banco", "tarjeta", "pago",
        "banque", "carte bancaire", "paiement",
        "banco", "cartão", "pagamento",
        "bankkonto", "kreditkarte", "zahlung",
        "rekening bank", "kartu kredit", "pembayaran",
        "банк", "банковская карта", "оплата",
        "banka", "kredi kartı", "ödeme",
        "銀行", "クレジットカード",
        "은행", "신용카드",
        "银行", "信用卡", "付款",
    ],

    "urgency": [
        "urgent", "immediately", "suspended", "locked",
        "limited time", "action required", "expire",
        "تجميد", "عاجل", "فوراً",
        "urgente", "inmediatamente", "suspendida", "expirado",
        "urgent", "immédiatement", "suspendu", "expiré",
        "urgente", "imediatamente", "suspenso", "expirado",
        "dringend", "sofort", "gesperrt", "abgelaufen",
        "mendesak", "segera", "ditangguhkan",
        "срочно", "немедленно", "заблокирован",
        "acil", "hemen", "askıya alındı",
        "緊急", "至急",
        "긴급", "즉시",
        "紧急", "立即",
    ],

    "prize_winning": [
        "congratulations", "you won", "winner", "lucky winner",
        "you've been selected",
        "تهانينا", "لقد فزت", "الفائز", "تم اختيارك",
        "felicidades", "has ganado", "ganador", "seleccionado",
        "félicitations", "vous avez gagné", "gagnant",
        "parabéns", "você ganhou", "vencedor",
        "glückwunsch", "sie haben gewonnen", "gewinner",
        "selamat", "anda menang", "pemenang",
        "поздравляем", "вы выиграли", "победитель",
        "tebrikler", "kazandınız", "kazanan",
        "おめでとう", "当選",
        "축하합니다", "당첨",
        "恭喜", "中奖",
    ],

    "spin_wheel": [
        "spin the wheel", "spin to win", "lucky wheel",
        "try your luck", "spin now",
        "أدر العجلة", "جرب حظك",
        "gira la ruleta", "prueba tu suerte",
        "tournez la roue", "tentez votre chance",
        "gire a roleta", "tente sua sorte",
        "drehen sie das rad",
        "putar roda", "coba keberuntungan",
        "крутите колесо", "испытайте удачу",
        "çarkı çevir", "şansını dene",
        "ルーレット", "回して",
        "룰렛", "돌려보세요",
        "转盘", "试试运气",
    ],

    "giveaway": [
        "giveaway", "free gift", "free prize",
        "claim your gift", "special reward",
        "هدية مجانية", "جائزة مجانية", "احصل على هديتك",
        "sorteo", "regalo gratis", "premio gratis",
        "cadeau gratuit", "prix gratuit",
        "presente grátis", "prêmio grátis",
        "kostenloses geschenk", "gratis geschenk",
        "hadiah gratis", "hadiah cuma-cuma",
        "подарок бесплатно", "бесплатный подарок",
        "ücretsiz hediye", "bedava ödül",
        "無料プレゼント", "無料ギフト",
        "무료 선물", "공짜 선물",
        "免费礼物", "免费奖品",
    ],

    "lottery": [
        "lottery", "jackpot", "lucky draw", "sweepstakes",
        "winning ticket",
        "يانصيب", "سحب", "تذكرة رابحة",
        "lotería", "sorteo", "boleto ganador",
        "loterie", "tirage au sort",
        "loteria", "sorteio", "bilhete premiado",
        "lotterie", "gewinnspiel",
        "undian", "lotre",
        "лотерея", "розыгрыш", "выигрышный билет",
        "piyango", "çekiliş",
        "宝くじ", "抽選",
        "복권", "추첨",
        "彩票", "抽奖",
    ],

    "reward_claim": [
        "claim your prize", "redeem reward",
        "collect your gift", "claim now",
        "استلم جائزتك", "احصل على مكافأتك",
        "reclama tu premio", "canjear recompensa",
        "réclamez votre prix", "réclamer votre récompense",
        "resgate sua recompensa", "resgate seu prêmio",
        "prämie einlösen", "geschenk abholen",
        "klaim hadiah", "tukar hadiah",
        "получить приз", "забрать подарок",
        "ödülünü al", "hediyeni al",
        "賞品を受け取る", "報酬を受け取る",
        "상품 받기", "보상 받기",
        "领取奖励", "领取奖品",
    ],

    "sensitive_data": [
        "cvv", "cvc", "pin", "national id", "date of birth",
        "social security number", "ssn",
        "الرقم القومي", "تاريخ الميلاد", "الرقم السري",
        "fecha de nacimiento", "documento de identidad",
        "date de naissance", "numéro de sécurité sociale",
        "data de nascimento", "número de identificação",
        "geburtsdatum", "personalausweis",
        "tanggal lahir", "nomor identitas",
        "дата рождения", "номер паспорта",
        "doğum tarihi", "kimlik numarası",
        "生年月日", "暗証番号",
        "생년월일", "주민등록번호",
        "出生日期", "身份证号码",
    ],

    "personal_information": [
        "full name", "phone number", "home address",
        "email address",
        "الاسم بالكامل", "رقم الهاتف", "عنوان المنزل", "البريد الإلكتروني",
        "nombre completo", "número de teléfono", "dirección",
        "nom complet", "numéro de téléphone", "adresse",
        "nome completo", "número de telefone", "endereço",
        "vollständiger name", "telefonnummer", "adresse",
        "nama lengkap", "nomor telepon", "alamat rumah",
        "полное имя", "номер телефона", "домашний адрес",
        "tam ad", "telefon numarası", "ev adresi",
        "氏名", "電話番号", "住所",
        "이름", "전화번호", "주소",
        "姓名", "电话号码", "家庭住址",
    ],

    "threat": [
        "account suspended", "account blocked", "unusual activity",
        "security breach",
        "تم تعليق الحساب", "تم حظر الحساب", "نشاط غير معتاد",
        "cuenta suspendida", "actividad inusual",
        "compte suspendu", "activité inhabituelle",
        "conta suspensa", "atividade incomum",
        "konto gesperrt", "ungewöhnliche aktivität",
        "akun ditangguhkan", "aktivitas mencurigakan",
        "аккаунт заблокирован", "подозрительная активность",
        "hesap askıya alındı", "şüpheli etkinlik",
        "アカウント停止", "不審なアクティビティ",
        "계정 정지", "비정상적인 활동",
        "账户已暂停", "异常活动",
    ],

    "call_to_action": [
        "click here", "continue", "submit", "update now",
        "get started",
        "اضغط هنا", "متابعة", "إرسال", "تحديث الآن",
        "haz clic aquí", "continuar", "enviar",
        "cliquez ici", "continuer", "soumettre",
        "clique aqui", "continuar", "enviar",
        "hier klicken", "weiter", "jetzt aktualisieren",
        "klik di sini", "lanjutkan", "kirim",
        "нажмите здесь", "продолжить", "отправить",
        "buraya tıklayın", "devam et", "gönder",
        "こちらをクリック", "続行",
        "여기를 클릭", "계속",
        "点击这里", "继续",
    ],
}



def normalize_text(text):
    text = str(text or "").lower()
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def analyze_ocr_text(text, keyword_groups=None):
    """Return explainable keyword indicators; not a phishing prediction."""
    groups = keyword_groups or DEFAULT_KEYWORDS
    normalized = normalize_text(text)
    result = {
        "ocr_text_length": len(normalized),
        "ocr_word_count": len(normalized.split()),
        "contains_url": bool(re.search(r"(https?://|www\.)\S+", normalized)),
        "contains_email": bool(
            re.search(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
                      str(text or ""), re.IGNORECASE)
        ),
    }
    total = 0
    for group, terms in groups.items():
        found = [term for term in terms if normalize_text(term) in normalized]
        result[f"{group}_keyword_count"] = len(found)
        result[f"{group}_keywords"] = " | ".join(found)
        total += len(found)
    result["total_keyword_matches"] = total
    return result
