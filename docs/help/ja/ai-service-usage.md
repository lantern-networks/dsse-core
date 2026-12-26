# AI サービスの利用

「AI サービスの利用」には、ユーザーが DSSE を経由して使った AI サービスと、送受信した量、使ったユーザーが表示されます。テナントの通信の記録のうち、下の表にある AI サービスの分を集計したものです。記録された通信をまとめたものなので、AI の利用のすべてを表すわけではありません。DSSE を通らない通信は含まれません。

## 対応している AI サービス

次のアドレスへの通信を、左の列の名前で集計します。画面の「AI サービス」の列にも、この名前が表示されます。`*.` は、そのドメインの下にあるすべてのアドレスを表します。`clients*.google.com` の `clients*` のように、文字のすぐあとに付く `*` は、数字を表します。

| AI サービス | アドレス |
|---|---|
| OpenAI ChatGPT | `chatgpt.com`、`chat.openai.com`、`api.openai.com`、`platform.openai.com`、`*.chatgpt.com`、`*.oaiusercontent.com`、`*.files.openai.com` |
| Anthropic Claude | `claude.ai`、`*.claude.ai`、`claude.com`、`*.claude.com`、`anthropic.com`、`*.anthropic.com`、`*.claudeusercontent.com` |
| Google Gemini | `gemini.google.com`、`aistudio.google.com`、`generativelanguage.googleapis.com`、`geminiweb-pa.clients*.google.com`、`push.clients*.google.com`、`content-push.googleapis.com`、`contribution-gemini.usercontent.google.com`、`contribution.usercontent.google.com`、`alkalimakersuite-pa.clients*.google.com`、`webchannel-alkalimakersuite-pa.clients*.google.com`、`alkalimakersuiteapplets.pa.clients*.google.com`、`notebook.google.com`、`notebooklm.google.com`、`enterprise.gemini.google.com` |
| Microsoft Copilot | `copilot.microsoft.com`、`*.copilot.microsoft.com`、`copilot.com`、`*.copilot.com`、`substrate.office.com`、`*.substrate.cosmic.office.net`、`copilot.cloud.microsoft`、`m365.cloud.microsoft`、`*.m365.cloud.microsoft`、`m365copilot.svc.cloud.microsoft`、`m365copilotapp.svc.cloud.microsoft`、`*.m365copilotapp.svc.cloud.microsoft`、`m365copilotchat.svc.cloud.microsoft` |
| GitHub Copilot | `api.githubcopilot.com`、`*.githubcopilot.com`、`copilot-proxy.githubusercontent.com` |
| Perplexity | `www.perplexity.ai`、`*.perplexity.ai` |
| Mistral | `chat.mistral.ai`、`*.mistral.ai`、`mistralaichatupprodswe.blob.core.windows.net`、`mistralaifilesapiprodswe.blob.core.windows.net` |
| DeepSeek | `deepseek.com`、`chat.deepseek.com`、`*.deepseek.com` |
| Grok | `grok.com`、`*.grok.com`、`x.ai`、`api.x.ai`、`*.grokusercontent.com` |
| Poe | `poe.com`、`*.poe.com` |
| Meta AI | `meta.ai`、`*.meta.ai` |
| Qwen | `chat.qwen.ai`、`qwen.ai`、`tongyi.aliyun.com`、`*.tongyi.aliyun.com` |
| Kimi | `kimi.com`、`www.kimi.com`、`kimi.moonshot.cn`、`*.moonshot.cn` |
| Doubao | `doubao.com`、`www.doubao.com`、`*.doubao.com` |
| Felo | `felo.ai`、`*.felo.ai` |

`substrate.office.com` には、Outlook など、Microsoft 365 のほかのアプリも接続します。その通信も「Microsoft Copilot」として集計されます。

## 期間

画面の上で、「24時間」「7日間」「30日間」から選びます。最初は「7日間」です。「再読み込み」で集計を読み直します。

合計の下の行には、数字が対象にしている範囲が、テナントのタイムゾーンで表示されます。件数の上限に達して、期間の始めまで読めなかったときは、「件数の上限に達したため、これより前の利用は含まれていません。」が加わります。最も古い記録が期間の始めより新しいときは、その記録の日時を入れた「（日時）より前の記録はありません。」が加わります。

## 合計と AI サービス

合計として、「AI のセッション（30分単位）」「AI への送信」「受信」が表示されます。「AI サービス」の表には、サービスごとに同じ3つの数字（「セッション（30分単位）」「送信」「受信」）が並びます。

セッションは、サービスが使われた30分の区切り（毎時0分と30分に始まる）の数です。同じ30分の中なら、誰が何回使っても、1つのサービスにつき1セッションと数えます。

## 誰がどの AI を使っているか

| 列 | 意味 |
|---|---|
| サインインしたユーザー | その通信が、テナントのどのユーザーのものかです。端末からの通信では、「IdP 連携」で端末の OS アカウントに割り当てたユーザーと、その下に OS アカウントを表示します。割り当てがないときは、OS アカウントだけを表示します。「ユーザーとサービスアカウント」に一致するユーザーがいれば、名前と部署を表示し、マウスを重ねると記録された ID が出ます。アナリストはこの一覧を読めないため、記録された ID が表示されます。分からないときは「—」です。記録にユーザーの取り込み元があるときは、名前のあとの括弧の中に表示します。取り込み元が違えば、ID が同じでも別の行に表示します。同じユーザーの行が続くときは、最初の行にだけ名前を表示します。 |
| 端末 | 通信が来た端末です。 |
| アプリ | 端末で通信を始めたアプリです。 |
| AI サービス上の名前（未検証） | AI サービスでのアカウントの名前です。通信から読み取ったものです。 |
| AI サービス上のメール（未検証） | AI サービスでのアカウントのメールアドレスです。通信から読み取ったものです。 |
| AI サービス | 使われたサービスです。 |
| 「セッション（30分単位）」「送信」「受信」 | この行の分の数字です。 |

名前とメールアドレスは、サービスが通信に含めていないときは空欄になります。どちらも確かめた情報ではないため、そのサービスに実際にサインインしたアカウントの証明にはなりません。会社のアカウントに見えても、DLP の対象から外れることはありません。

AI サービスのアカウントが個人向けのメールサービス（Gmail、Outlook.com、iCloud など）のアドレスである行には、テナントのユーザーが分かっているかどうかにかかわらず、「シャドー AI の可能性」と表示されます。この表示も未検証の情報から判断したものです。確認のきっかけとして使ってください。

セッションは行ごとに数えるため、1つのサービスの行を足し合わせると、そのサービスの合計より多くなることがあります。

## 注意

- テナントの管理者、アナリスト、監査者は、自分のテナントの分を見られます。オペレーターは、顧客のテナントに入り、そのテナントから運用を任されている間だけ見られます。テナントに入っていないオペレーターのナビには、この画面はありません。
- 期間内に AI サービスの通信がないときは、「AI サービスへのアクセスの記録はまだありません。」と表示されます。
- 集計のもとになった一つひとつの記録は、「ログと監査」で確かめられます。

## 関連する文書（英語）

- [Audit logs and data handling](../../audit-and-data.md#ai-service-usage)：記録からの集計のしかたと、範囲の行の意味。
