# 해외 고객에게 보내는 첫 안내 초안, 영어와 일본어 (P20 · P36)

한국의 작은 회사에서 난 유출에 해외 고객의 정보가 들어 있을 때 씁니다. 해외 고객에게는 안내가 늦거나 한국어로만 나가는 일이 생깁니다. 그 사이에 예약이나 주문 내용을 아는 사람이 회사 이름으로 가짜 결제를 요구한 사고가 여러 나라에서 있었습니다.

> **법률 자문이 아닙니다.** 그리고 **그 언어를 잘하는 사람이 반드시 읽은 뒤에 보냅니다.** 영어와 일본어 글은 AI인 Opus 5.6이 썼고, 원어민의 검토를 받지 않았습니다. 빈칸을 채우면 조사와 어순이 어긋날 수 있습니다.

한국 고객에게 보내는 안내와 첫날의 순서는 [INCIDENT_NOTICE.md](INCIDENT_NOTICE.md)에 있습니다. 한국의 신고 의무는 해외 고객에게 따로 알린다고 해서 없어지지 않습니다. 한국 법은 고객의 국적을 나누지 않으므로, 해외 고객에게도 72시간 안에 법이 정한 내용을 모두 알리는 것이 안전합니다([개인정보 보호법 제34조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95/%EC%A0%9C34%EC%A1%B0), [시행령 제39조](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95%EC%8B%9C%ED%96%89%EB%A0%B9/%EC%A0%9C39%EC%A1%B0)). 편지의 "Your rights"와 "お客様の権利"가 그래서 들어 있습니다.

---

## 1. 보내는 순서

1. **나라별로 셉니다.** 어느 나라 고객이 몇 명이고 무슨 정보인지 적습니다. 주소가 없으면 언어 설정이나 전화번호의 나라 번호로 짐작하고 "추정"이라고 적습니다.

   | 나라 | 인원 | 정보 | 연락 방법 | 신고할 곳과 기한 |
   |---|---|---|---|---|
   | [ ] | [ ] | [ ] | [ ] | [ ] |

2. **누구에게 언제까지 알리는지 첫날 확인합니다.** [나라별 규칙](../../docs/world/RULES.md)에서 봅니다. 첫 신고를 유럽연합과 영국은 72시간, 싱가포르는 3일, 일본은 3~5일 안에 하라고 하고, 더 짧은 나라도 있습니다. 우리 회사에 그 나라 법이 적용되는지 모르면 변호사에게 묻습니다. 묻느라 기한을 넘기지 않습니다.
3. 아래 편지의 빈칸을 채웁니다. 모르는 것은 지우지 않고 "확인 중"이라고 씁니다. **아직 하지 않은 일은 지웁니다.** 신고하지 않았으면 "신고했습니다"라고 쓰지 않습니다.
4. **한국어 번역과 한 줄씩 비교하고**, 그 언어를 잘하는 사람이 읽습니다. 읽은 사람과 시각: [ ]
5. [보내기 전 확인](INCIDENT_NOTICE.md#4-고객에게-보내는-첫-안내)을 합니다. 링크를 넣지 않고 한 사람에게 한 통씩 보내는 것은 해외 고객에게도 같습니다.
6. 편지를 보내는 때에 홈페이지 공지도 올립니다. 편지를 받은 사람이 진짜인지 확인할 곳이 됩니다.
7. 영어나 일본어 문의에 답할 사람을 정합니다: [ ]. 없으면 메일로만 받고, 답하는 데 걸리는 날을 적습니다.

**빈칸을 쓰는 방법**

- 날짜는 달을 글자로 씁니다. `01/02`는 나라마다 1월 2일이나 2월 1일로 읽습니다. 영어는 `2 January 2027`, 일본어는 `2027年1月2日`로 씁니다.
- 시각에는 한국 시간이라고 붙입니다. 영어는 `Korea time (UTC+9)`, 일본어는 `韓国時間`입니다.
- 전화번호는 `+82`로 시작하게 씁니다. 처음의 0은 뺍니다. 1588 같은 대표번호는 외국에서 걸리지 않을 수 있으니 02나 010으로 시작하는 번호를 씁니다.
- 고객 명단이나 고객의 글을 번역 사이트와 AI에 붙여 넣지 않습니다. 빈칸이 있는 초안만 넣습니다.

**"돈과 비밀번호를 묻지 않습니다"는 지킬 수 있을 때만 씁니다.** 이 사고를 이유로 결제 링크를 보내거나 비밀번호를 묻는 일을 모든 직원과 상담 업체가 멈춰야 합니다. 평소 주문에서 메일로 결제를 받는다면 그 방법도 당분간 바꿉니다.

---

## 2. 영어 편지

```text
Subject: Notice of a personal data breach at [Service name]

Dear [Customer name],

We are [Company name], the company in South Korea that runs [Service name].
We are writing to let you know that a security incident has affected some of your personal data. We are sorry that this has happened.

What happened
- We became aware of the incident on [2 January 2027 at 09:10, Korea time (UTC+9)].
- [An unauthorised person gained access to our order management system.]
- This happened [on 1 January 2027 / between ... and ... / on a date we are still working to confirm].

Your data
- The data affected: [your name, email address, delivery address and order details].
- We are still checking [whether your phone number was also affected].

What this could mean for you
- [Someone may use these details to send you a convincing message that appears to come from us, or to try to log in to your other accounts.]

What we have done
- [On 2 January 2027 we blocked the account that was used and cut off access to the system from the internet.]
- [We have reported the incident to the Korean authorities.]
- We will now [finish checking our access records and tell you what we find].

What you can do now
- [Choose from the list in section 6.]

Your rights
- If you suffer a loss because of this breach, you may be able to claim compensation from us under South Korean law. Even if the exact loss is hard to prove, the law allows a claim of up to 3 million Korean won.
- You can also ask South Korea's Personal Information Dispute Mediation Committee to help settle the matter without going to court.
- To report a loss or make a claim, contact us using the details below. [Please tell us what happened and attach any receipts or messages. We will reply within ten working days.]

Please watch out for messages that misuse our name
- We will not ask you for a payment, card details, a password or a one-time code because of this incident, whether by email, phone, text message or chat.
- We have not asked anyone else to contact you for these on our behalf.
- If you receive a message like this, please do not pay, click on any links or reply, even if it mentions your real order or booking. Contact us using the details below.

How to contact us
- [Name or team], [email address], [+82 phone number]
- We aim to reply in [English] within [two] working days.

We will write to you again by [9 January 2027], even if we have nothing new to report.
We have not put any links in this message. To check that it is genuine, go to our website the way you normally do and look for the notice there.

[Name], [Position]
[Company name], [Postal address], Republic of Korea
[Date]
```

**한국어 번역**

```text
제목: [서비스 이름]의 개인정보 유출 안내

[고객 이름] 님께

저희는 한국에서 [서비스 이름]을 운영하는 [회사 이름]입니다.
보안 사고가 고객님의 개인정보 일부에 영향을 준 것을 알려 드립니다. 이런 일이 생겨 죄송합니다.

일어난 일
- 저희는 [2027년 1월 2일 09시 10분, 한국 시간(UTC+9)]에 사고를 알았습니다.
- [권한이 없는 사람이 저희 주문 관리 시스템에 접속했습니다.]
- 사고가 일어난 때는 [2027년 1월 1일 / ...부터 ...까지 / 아직 확인하고 있습니다]입니다.

고객님의 정보
- 영향을 받은 정보: [이름, 메일 주소, 배송지, 주문 내용]
- 아직 확인하고 있는 것: [전화번호도 영향을 받았는지]

고객님에게 생길 수 있는 일
- [누군가 이 정보로 저희가 보낸 것처럼 그럴듯한 메시지를 보내거나, 고객님의 다른 계정에 로그인하려고 할 수 있습니다.]

저희가 한 일
- [2027년 1월 2일에 사고에 쓰인 계정을 막고, 인터넷에서 그 시스템에 접속할 수 없게 했습니다.]
- [한국의 담당 기관에 신고했습니다.]
- 이제 [접속 기록을 끝까지 확인하고 알게 된 것을 알려 드리겠습니다].

지금 하실 수 있는 일
- [6장의 목록에서 골라 씁니다.]

고객님의 권리
- 이 유출로 손해를 입으시면 한국 법에 따라 저희에게 배상을 청구하실 수 있습니다. 정확한 손해액을 증명하기 어려워도 300만 원까지 청구하는 방법이 법에 있습니다.
- 소송을 하지 않고 한국의 개인정보 분쟁조정위원회에 해결을 도와 달라고 신청하실 수도 있습니다.
- 손해를 알리거나 배상을 청구하시려면 아래 연락처로 연락해 주십시오. [일어난 일을 알려 주시고 영수증이나 메시지를 붙여 주십시오. 근무일 기준 10일 안에 답해 드립니다.]

저희 이름을 함부로 쓴 메시지를 조심해 주십시오
- 저희는 이 사고를 이유로 결제, 카드 정보, 비밀번호, 일회용 인증번호를 요구하지 않습니다. 메일, 전화, 문자, 채팅 모두 같습니다.
- 저희를 대신해 이것을 요구하도록 다른 사람에게 맡긴 일도 없습니다.
- 그런 메시지를 받으시면, 고객님의 실제 주문이나 예약 내용이 들어 있더라도 돈을 보내거나 링크를 누르거나 답장하지 마십시오. 아래 연락처로 저희에게 알려 주십시오.

연락처
- [이름 또는 부서], [메일 주소], [+82 전화번호]
- [영어]로 근무일 기준 [2]일 안에 답해 드리려고 합니다.

새로 알려 드릴 것이 없더라도 [2027년 1월 9일]까지 다시 연락드리겠습니다.
이 메시지에는 링크를 넣지 않았습니다. 진짜인지 확인하시려면 평소 쓰시는 방법으로 저희 홈페이지에 들어가 공지를 찾아 주십시오.

[이름], [직책]
[회사 이름], [우편 주소], 대한민국
[날짜]
```

---

## 3. 일본어 편지

```text
件名：お客様の個人情報の漏えいに関するお詫びとお知らせ（[サービス名]）

[お客様のお名前] 様

韓国で[サービス名]を運営しております[会社名]です。
このたび、[当社への不正アクセスにより]、お客様の個人情報の一部が漏えいしたことを確認いたしました。お客様にはご迷惑とご心配をおかけしておりますこと、心よりお詫び申し上げます。

1．概要
・当社が事態を把握した日時：[2027年1月2日 9時10分（韓国時間）]
・発生した日時：[2027年1月1日／確認中]
・内容：[第三者が、当社の注文管理システムに不正にアクセスしました。]

2．漏えいした、または漏えいしたおそれのあるお客様の情報
・[お名前、メールアドレス、お届け先のご住所、ご注文内容]
・確認中の項目：[電話番号]

3．原因
・[管理者のアカウントが不正に使用されました。／現在調査中です。]

4．二次被害またはそのおそれ
・[現時点では、お客様の情報が不正に利用された事実は確認されておりません。ただし、今後、当社を装った不審なメールや電話があるおそれがございます。]

5．当社の対応
・[1月2日に、不正に使用されたアカウントを停止し、外部から該当システムにアクセスできないようにいたしました。]
・[韓国の関係当局に報告いたしました。]

6．お客様へのお願い
・[「6章」の一覧から選んで記入]

7．お客様の権利
・本件により損害が生じた場合、韓国の法律に基づき、当社に損害賠償を請求できる場合があります。損害額の証明が難しい場合でも、300万ウォンを上限として請求できる制度があります。
・裁判によらず、韓国の個人情報紛争調停委員会に調停を申し立てることもできます。
・被害のご連絡や賠償のご請求は、下記の窓口で承ります。[被害の状況をお知らせいただき、領収書やメッセージがあれば添えてください。10営業日以内にお返事いたします。]

8．当社を装った連絡にご注意ください
・本件を理由に、当社がメール、電話、SMS、チャットなどでお支払いをお願いしたり、カード情報、パスワード、認証コードをお尋ねしたりすることはありません。
・こうした連絡をほかの会社や個人に依頼することもありません。
・このような連絡を受けた場合は、実際のご注文やご予約の内容が書かれていても、お支払いや返信をしたり、リンクを開いたりせず、下記の窓口までお知らせください。

9．お問い合わせ窓口
・[担当部署]　メール：[メールアドレス]　電話：[+82 電話番号]
・[日本語]で承ります。[2]営業日以内を目安にお返事いたします。

新たにお知らせする内容がない場合も、[2027年1月9日]までに改めてご連絡いたします。
このメールにはリンクを記載しておりません。当社からのメールかどうかは、普段お使いの方法で当社のホームページを開き、掲載しているお知らせでご確認ください。

[日付]
[会社名]　[役職]　[氏名]
韓国 [住所]
```

**한국어 번역**

```text
제목: 고객님의 개인정보 유출에 관한 사과와 안내([서비스 이름])

[고객 이름] 님

한국에서 [서비스 이름]을 운영하는 [회사 이름]입니다.
이번에 [저희 회사에 대한 불법 접속으로] 고객님의 개인정보 일부가 유출된 것을 확인했습니다. 고객님께 불편과 걱정을 끼쳐 드려 진심으로 사과드립니다.

1. 개요
- 저희가 사고를 안 일시: [2027년 1월 2일 9시 10분(한국 시간)]
- 일어난 일시: [2027년 1월 1일 / 확인 중]
- 내용: [제삼자가 저희 주문 관리 시스템에 불법으로 접속했습니다.]

2. 유출됐거나 유출됐을 우려가 있는 고객님의 정보
- [이름, 메일 주소, 배송지 주소, 주문 내용]
- 확인 중인 항목: [전화번호]

3. 원인
- [관리자 계정이 부정하게 쓰였습니다. / 지금 조사하고 있습니다.]

4. 2차 피해 또는 그 우려
- [지금까지 고객님의 정보가 부정하게 이용된 사실은 확인되지 않았습니다. 다만 앞으로 저희를 사칭한 수상한 메일이나 전화가 갈 우려가 있습니다.]

5. 저희의 대응
- [1월 2일에 부정하게 쓰인 계정을 정지하고, 외부에서 그 시스템에 접속할 수 없게 했습니다.]
- [한국의 관계 기관에 보고했습니다.]

6. 고객님께 드리는 부탁
- [6장의 목록에서 골라 씁니다]

7. 고객님의 권리
- 이 일로 손해가 생기면 한국 법에 따라 저희에게 손해배상을 청구하실 수 있는 경우가 있습니다. 손해액을 증명하기 어려워도 300만 원까지 청구할 수 있는 제도가 있습니다.
- 재판을 하지 않고 한국의 개인정보 분쟁조정위원회에 조정을 신청하실 수도 있습니다.
- 피해 연락과 배상 청구는 아래 창구에서 받습니다. [피해 상황을 알려 주시고, 영수증이나 메시지가 있으면 붙여 주십시오. 10영업일 안에 답해 드립니다.]

8. 저희를 사칭한 연락을 조심해 주십시오
- 이 일을 이유로 저희가 메일, 전화, 문자, 채팅 등으로 결제를 부탁하거나 카드 정보, 비밀번호, 인증번호를 묻는 일은 없습니다.
- 이런 연락을 다른 회사나 사람에게 맡기는 일도 없습니다.
- 그런 연락을 받으시면 실제 주문이나 예약 내용이 적혀 있더라도 돈을 보내거나 답장하거나 링크를 열지 마시고, 아래 창구로 알려 주십시오.

9. 문의 창구
- [담당 부서], 메일: [메일 주소], 전화: [+82 전화번호]
- [일본어]로 받습니다. [2]영업일 안을 목표로 답해 드립니다.

새로 알려 드릴 내용이 없더라도 [2027년 1월 9일]까지 다시 연락드리겠습니다.
이 메일에는 링크를 넣지 않았습니다. 저희가 보낸 메일인지는 평소 쓰시는 방법으로 저희 홈페이지를 열어 올려 둔 공지에서 확인해 주십시오.

[날짜]
[회사 이름] [직책] [이름]
한국 [주소]
```

"부정하게 이용된 사실은 확인되지 않았습니다"는 **실제로 찾아본 뒤에만** 씁니다. 찾아보지 않았으면 "확인 중(確認中です)"이라고 씁니다.

---

## 4. 홈페이지 짧은 공지

첫 화면에서 바로 보이게 올립니다. 고객의 이름이나 주문 번호는 적지 않습니다. 이 짧은 공지는 편지를 대신하지 못합니다. 연락처를 모르는 고객에게 홈페이지로 대신 알리려면 **편지에 있는 내용을 모두 30일 이상** 올립니다([시행령 제39조 제3항](https://www.law.go.kr/%EB%B2%95%EB%A0%B9/%EA%B0%9C%EC%9D%B8%EC%A0%95%EB%B3%B4%EB%B3%B4%ED%98%B8%EB%B2%95%EC%8B%9C%ED%96%89%EB%A0%B9/%EC%A0%9C39%EC%A1%B0)).

**영어**

```text
Security notice, [2 January 2027]

On [2 January 2027] we learned that [an unauthorised person had gained access to customer data in our order system]. We are sorry that this has happened. The data affected includes [names, email addresses, delivery addresses and order details]. We are still checking [how many customers are affected].

We have [cut off this access and reported the incident to the Korean authorities]. [We are contacting affected customers directly.]

We will not ask you for a payment, card details, a password or a one-time code because of this incident. If someone asks for these in our name, please do not pay, click on any links or reply.

Questions: [email address], [+82 phone number]. Next update: [9 January 2027].
```

**한국어 번역**

```text
보안 안내, [2027년 1월 2일]

저희는 [2027년 1월 2일]에 [권한이 없는 사람이 주문 시스템의 고객 정보에 접속한] 것을 알았습니다. 이런 일이 생겨 죄송합니다. 영향을 받은 정보에는 [이름, 메일 주소, 배송지, 주문 내용]이 있습니다. [영향을 받은 고객이 몇 분인지]는 아직 확인하고 있습니다.

저희는 [이 접속을 막고 한국의 담당 기관에 신고했습니다]. [영향을 받은 고객님께는 직접 연락드리고 있습니다.]

저희는 이 사고를 이유로 결제, 카드 정보, 비밀번호, 일회용 인증번호를 요구하지 않습니다. 누가 저희 이름으로 요구하면 돈을 보내거나 링크를 누르거나 답장하지 마십시오.

문의: [메일 주소], [+82 전화번호]. 다음 안내: [2027년 1월 9일].
```

**일본어**

```text
個人情報の漏えいに関するお詫びとお知らせ（[2027年1月2日]）

[2027年1月2日]、[第三者が、当社の注文システムにあるお客様の情報に不正にアクセスしたこと]を確認いたしました。対象となる情報は[お名前、メールアドレス、お届け先のご住所、ご注文内容]です。[対象となるお客様の人数]は現在確認中です。

当社では[不正アクセスの経路を遮断し、韓国の関係当局に報告いたしました]。[対象のお客様には個別にご連絡しております。]

本件を理由に、当社がお支払いをお願いしたり、カード情報、パスワード、認証コードをお尋ねしたりすることはありません。当社を名乗るこのような連絡があっても、お支払いや返信をしたり、リンクを開いたりしないでください。

お客様にはご迷惑とご心配をおかけし、心よりお詫び申し上げます。

お問い合わせ：[メールアドレス]、[+82 電話番号]　次回のお知らせ：[2027年1月9日]
```

**한국어 번역**

```text
개인정보 유출에 관한 사과와 안내([2027년 1월 2일])

[2027년 1월 2일]에 [제삼자가 저희 주문 시스템에 있는 고객 정보에 불법으로 접속한 것]을 확인했습니다. 대상이 되는 정보는 [이름, 메일 주소, 배송지 주소, 주문 내용]입니다. [대상 고객의 인원]은 지금 확인하고 있습니다.

저희는 [불법 접속 경로를 막고 한국의 관계 기관에 보고했습니다]. [대상 고객님께는 개별로 연락드리고 있습니다.]

이 일을 이유로 저희가 결제를 부탁하거나 카드 정보, 비밀번호, 인증번호를 묻는 일은 없습니다. 저희를 사칭한 이런 연락이 와도 돈을 보내거나 답장하거나 링크를 열지 마십시오.

고객님께 불편과 걱정을 끼쳐 드려 진심으로 사과드립니다.

문의: [메일 주소], [+82 전화번호]. 다음 안내: [2027년 1월 9일]
```

---

## 5. 나라에 따라 더 넣을 것

### 유럽연합(EU)과 영국

유출로 고객이 큰 피해를 볼 수 있으면 바로 알리고, 쉬운 말로 아래 내용을 넣으라고 정합니다([EU GDPR 제34조](https://gdpr-info.eu/art-34-gdpr/), [제33조 제3항](https://gdpr-info.eu/art-33-gdpr/)). 2장의 편지에 자리가 있으니 지우지 않습니다. 영국에는 따로 된 영국 GDPR이 있습니다. 편지에 넣을 내용은 같고, 감독기관 신고는 영국에 따로 합니다([나라별 규칙의 영국](../../docs/world/RULES.md#gb)).

| 넣을 것 | 편지의 자리 |
|---|---|
| 어떤 유출인지 | What happened, Your data |
| 생길 수 있는 결과 | What this could mean for you. "위험할 수 있습니다"라고만 쓰지 않고 무슨 일이 생길 수 있는지 씁니다 |
| 회사가 했거나 하려는 조치. 피해를 줄이는 조치도 적습니다 | What we have done |
| 더 물어볼 연락처. 개인정보 보호책임자(DPO)가 있으면 그 이름과 연락처 | How to contact us |

EU나 영국에 대리인을 두었으면 연락처에 함께 적습니다. 감독기관에 민원을 낼 수 있다는 아래 문장도 "Your rights"에 더하는 것을 권합니다.

```text
You also have the right to complain to the data protection authority in your country.
(한국어: 고객님은 사시는 나라의 개인정보 감독기관에 민원을 낼 수도 있습니다.)
```

EU의 고객이 모두 영어를 읽지는 않습니다. 평소 독일어나 프랑스어로 팔았다면 그 언어로 보냅니다.

### 일본

본인에게 알릴 내용은 다섯 가지입니다. 개요, 정보의 항목, 원인, 2차 피해나 그 우려가 있는지와 그 내용, 그 밖에 참고할 내용입니다([일본 개인정보보호위원회 지침 통칙편 3-5-4](https://www.ppc.go.jp/personalinfo/legal/guidelines_tsusoku/)). 3장의 편지는 1번부터 이 순서로 썼습니다. 6번부터는 그 밖에 참고할 내용입니다. **원인과 2차 피해의 자리를 지우지 않습니다.** 모르면 "調査中です(조사 중입니다)"라고 씁니다.

같은 지침의 8장은 외국의 온라인 쇼핑몰이 일본 소비자에게 물건을 팔면서 그 소비자의 정보를 다루면 일본 법이 적용된다고 예를 듭니다. 한국 회사라는 이유로 빠지지 않습니다.

### 미국 캘리포니아

미국은 주마다 규칙이 다릅니다. 캘리포니아는 이름과 함께 카드번호나 의료정보가 유출됐거나, 이메일과 비밀번호가 함께 유출됐을 때처럼 정한 경우에 편지의 제목과 소제목까지 법으로 정해 두었습니다([나라별 규칙의 해당 조문](../../docs/world/RULES.md#us-ca-1798-82-content)). 제목을 `Notice of Data Breach`로 바꾸고, 2장의 내용을 아래 소제목으로 옮깁니다. 유출을 안 날부터 달력으로 30일 안에 보냅니다.

| 법이 정한 소제목 | 2장의 편지에서 옮길 내용 |
|---|---|
| What Happened? | What happened. 사고 날짜와 편지를 보내는 날짜도 적습니다 |
| What Information Was Involved? | Your data |
| What We Are Doing | What we have done |
| What You Can Do | What this could mean for you, What you can do now, Please watch out for messages that misuse our name |
| For More Information | Your rights, How to contact us |

사회보장번호나 운전면허 번호가 유출됐다면 신용정보회사의 연락처처럼 더 넣을 것이 있습니다. 위의 조문 아래 "주의할 점"에 적었습니다.

### 그 밖의 나라

뉴욕, 캐나다, 호주, 싱가포르, 대만, 중국 등에서 편지에 넣으라고 한 내용과 기한은 [나라별 규칙](../../docs/world/RULES.md)에 있습니다. 거기에도 없으면 변호사나 그 나라의 감독기관에 묻습니다.

---

## 6. 고객에게 권할 일

유출된 정보에 맞는 줄만 골라 편지에 옮깁니다.

| 유출된 정보 | 영어 | 일본어 | 한국어 뜻 |
|---|---|---|---|
| 비밀번호 | Change your password with us and on every other service where you use the same one. Turn on two-step verification where you can. | 当サービスのパスワードを変更してください。同じパスワードをお使いの他のサービスでも変更をお願いいたします。可能であれば二段階認証を有効にしてください。 | 저희 서비스의 비밀번호를 바꾸십시오. 같은 비밀번호를 쓰는 다른 서비스에서도 바꾸십시오. 가능하면 2단계 인증을 켜십시오 |
| 이름, 연락처, 주문이나 예약 내용 | Be careful with calls and messages about deliveries, refunds or bookings, even if the details in them are correct. | 配送、返金、ご予約に関する電話やメッセージは、内容が正しくても十分にご注意ください。 | 배송, 환불, 예약에 관한 전화와 메시지는 내용이 맞더라도 조심하십시오 |
| 카드번호 | Contact your card company and ask for a new card. Check your statements for payments you do not recognise. | カード会社に連絡し、カードの再発行をご依頼ください。ご利用明細に心当たりのない請求がないかもご確認ください。 | 카드사에 연락해 새 카드를 요청하십시오. 사용 내역에 모르는 결제가 없는지도 확인하십시오 |
| 계좌번호 | Contact your bank and check your account for payments you do not recognise. | 銀行に連絡し、心当たりのない出金がないかご確認ください。 | 은행에 연락하고 모르는 출금이 없는지 확인하십시오 |
| 여권이나 신분증 사진 | Ask the authority that issued the document whether you should replace it. | 発行した機関に、再発行が必要かどうかをご相談ください。 | 발급한 기관에 다시 발급받아야 하는지 물어보십시오 |

---

## 7. 이 초안이 해결하지 못하는 것

- 나라마다 정한 내용을 모두 담았다고 보장하지 않습니다. EU, 영국, 일본, 미국 캘리포니아의 규정과 맞춰 봤습니다. 영국 법령 사이트는 쓰는 날(2027년 1월 2일) 열리지 않아 인터넷 보존소의 사본으로 읽었고, 캘리포니아 조문은 공식 글을 옮겨 실은 다른 사이트에서 읽었습니다.
- 사칭을 막지는 못합니다. 고객이 알아보게 도울 뿐입니다. 사칭 메시지가 실제로 돌면 그 내용을 홈페이지 공지에 더합니다.
- 기관에 내는 신고서는 들어 있지 않습니다. 기관마다 양식이 다릅니다.
- 이 영어와 일본어가 원어민에게 얼마나 자연스러운지는 **Opus 5.6도 모릅니다.** 그래서 사람이 읽어야 합니다.
