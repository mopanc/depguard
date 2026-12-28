#!/usr/bin/env node
/**
 * Writes the Portuguese version of the attack pages (docs/pt/) from the English ones
 * (docs/attacks.html and docs/attacks/), with the sentences below, and the Portuguese copy of the example on the home page.
 * The English text is the source: change it first.
 *
 *   node scripts/attacks-pt.mjs           write the files
 *   node scripts/attacks-pt.mjs --check   exit 1 if they are out of date
 *
 * Fails when a sentence here is no longer in any page, or when a page has text without translation.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const docs = join(dirname(fileURLToPath(import.meta.url)), '..', 'docs')
// attacks.html and not attacks/index.html: Netlify would redirect /attacks to /attacks/.
const PAGES = ['attacks.html', 'attacks/chalk-debug.html']

const T = [
  // Shared
  ['>Skip to content<', '>Saltar para o conteúdo<'],
  ['aria-label="depguard home"', 'aria-label="página inicial do depguard"'],
  ['<a class="brand" href="/"', '<a class="brand" href="/pt"'],
  ['<a href="/#how">How it works</a>', '<a href="/pt#onde">Como funciona</a>'],
  ['<a href="/early-warning">Early warning</a>', '<a href="/pt/early-warning">Alerta precoce</a>'],
  ['<a href="/contact">Contact</a>', '<a href="/pt/contact">Contacto</a>'],
  ['href="/attacks" aria-current="page">Attacks<', 'href="/pt/attacks" aria-current="page">Ataques<'],
  ['<a href="/attacks">Attacks</a>', '<a href="/pt/attacks">Ataques</a>'],
  ['depguard is free and open source (Apache-2.0), made by', 'O depguard é gratuito e open source (Apache-2.0), feito por'],
  ['Anonymous visit counts, no cookies.', 'Contagem anónima de visitas, sem cookies.'],
  ['Made in Portugal, in the European Union', 'Feito em Portugal, na União Europeia'],
  ['Also on', 'Também em'],
  ['>Play<', '>Ver<'], ['>Back<', '>Anterior<'], ['>Next<', '>Seguinte<'],
  ['>Copy command<', '>Copiar comando<'],
  ['>Where depguard comes in<', '>Onde entra o depguard<'],
  ['>Sources: ', '>Fontes: '],
  ['npm publish times', 'horas de publicação no npm'],
  ['debug advisory', 'aviso do debug'], ['chalk advisory', 'aviso do chalk'], ['>advisory<', '>aviso oficial<'], ['the author, on GitHub', 'o autor, no GitHub'],

  // Index: head and numbers
  ['How npm attacks work, explained with real cases | depguard', 'Como funcionam os ataques ao npm, com casos reais | depguard'],
  ['Ten ways attackers poison the software parts everyone uses, each shown step by step with a real case: hijacked authors, worms, lookalike names, names invented by AI, fake interviews, fake AI tools, orders to your AI and invisible code.', 'Dez formas de envenenar as peças de software que toda a gente usa, cada uma passo a passo e com um caso real: autores sequestrados, worms, nomes parecidos, nomes inventados pela IA, falsas entrevistas, falsas ferramentas de IA, ordens à tua IA e código invisível.'],
  ['How software gets poisoned', 'Como se envenena software'],
  ['Almost every app and website is built from free parts made by strangers. Most are honest. These are ten ways the others get in, each with a real case. No technical knowledge needed: press Play.', 'Quase todas as apps e sites são feitos com peças gratuitas criadas por desconhecidos. A maioria é honesta. Estas são dez formas de os outros entrarem, cada uma com um caso real. Não precisas de saber nada de técnico: carrega em Ver.'],
  ['new malicious packages found in 2025. About one every 69 seconds.', 'novos pacotes maliciosos encontrados em 2025. Cerca de um a cada 69 segundos.'],
  ['<b>454,600</b>', '<b>454 600</b>'], ['<b>Over 99%</b>', '<b>Mais de 99%</b>'], ['<b>1.96 million</b>', '<b>1,96 milhões</b>'],
  ["of that year's malware was on npm, the shop where websites get their JavaScript parts.", 'do malware desse ano estava no npm, a loja onde os sites vão buscar as peças de JavaScript.'],
  ['malicious packages found since 2017.', 'de pacotes maliciosos encontrados desde 2017.'],
  ['You ask for 1. You get 278.', 'Pedes 1. Recebes 278.'],
  ['Installing <code>jest</code>, a popular testing tool, brings 277 more packages with it. One bad one is enough.', 'Instalar o <code>jest</code>, uma ferramenta de testes muito usada, traz mais 277 pacotes atrás. Basta um mau.'],
  ['<b>jest itself is clean.</b> We chose it because it is popular, not because of any problem: it has no malicious version on record. On 26 December 2026, neither did any of the other 277, in the versions installed. Some, such as <code>chalk</code> and <code>debug</code>, were hijacked in the past and are clean today.', '<b>O jest está limpo.</b> Escolhemo-lo por ser popular, não por ter algum problema: não tem nenhuma versão maliciosa conhecida. A 26 de dezembro de 2026, os outros 277 também não, nas versões instaladas. Alguns, como o <code>chalk</code> e o <code>debug</code>, foram sequestrados no passado e hoje estão limpos.'],
  ['One blue square, the package you chose, among 277 grey ones that came with it', 'Um quadrado azul, o pacote que escolheste, entre 277 cinzentos que vieram com ele'],
  ['>2025 numbers<', '>números de 2025<'], ['>total up to September 2026<', '>total até setembro de 2026<'], ['</a> and <a href="https://www.sonatype.com', '</a> e <a href="https://www.sonatype.com'],
  ['; the 69 seconds is our division. The 278 is our own count, on 26 December 2026, with jest 30.5.2 on a Mac; it changes a little between systems. Big numbers need care: many of these packages are published in bulk. In our own list, 6 in 10 were registered in a single month. Cases like the ones on this page matter more.', '; os 69 segundos são uma conta nossa. Os 278 também foram contados por nós, a 26 de dezembro de 2026, com o jest 30.5.2 num Mac; muda um pouco de sistema para sistema. Números grandes pedem cuidado: muitos destes pacotes são publicados em massa. Na nossa própria lista, 6 em cada 10 foram registados num só mês. Casos como os desta página pesam mais.'],
  ['aria-label="Types of attack"', 'aria-label="Tipos de ataque"'],

  // 1. Hijacked author (also on the case page and the home page)
  ['data-tab="Hijacked author"', 'data-tab="Autor sequestrado"'],
  ['The author is real. The update is not.', 'O autor é verdadeiro. A atualização não.'],
  ['Like a thief who steals the uniform and the van of a delivery driver you have trusted for years.', 'Como um ladrão que rouba a farda e a carrinha do estafeta em quem confias há anos.'],
  ['The author gets a trick email', 'O autor recebe um email falso'],
  ['It looks like it comes from npm, the public shop where developers get free building blocks for their software. It says the account will be locked.', 'Parece vir do npm, a loja pública onde os programadores vão buscar peças gratuitas para o seu software. Diz que a conta vai ser bloqueada.'],
  ['The author signs in on a fake page', 'O autor entra numa página falsa'],
  ["The page belongs to the attacker, who now has the keys to the author's npm account.", 'A página é do atacante, que fica com as chaves da conta do autor no npm.'],
  ['A poisoned update goes out', 'Sai uma atualização envenenada'],
  ["The attacker publishes a new version under the author's real name. Nothing looks strange.", 'O atacante publica uma versão nova com o nome verdadeiro do autor. Nada parece estranho.'],
  ['Developers receive it', 'Os programadores recebem-na'],
  ['Projects around the world pick up the newest version, often without anyone choosing it.', 'Projetos em todo o mundo apanham a versão mais recente, muitas vezes sem ninguém a escolher.'],
  ['It ends up in websites', 'Acaba dentro dos sites'],
  ['The bad code travels inside the finished website. In this case it waited for people to send cryptocurrency, and swapped the address.', 'O código mau viaja dentro do site já pronto. Neste caso, esperava que alguém enviasse criptomoedas e trocava o endereço.'],
  ['depguard waits a day', 'O depguard espera um dia'],
  ['A version published less than 24 hours ago is held back. This one was gone from npm the same day.', 'Uma versão publicada há menos de 24 horas fica em espera. Esta desapareceu do npm no próprio dia.'],
  [':fake email', ':email falso'], [':password"', ':password"'], [':update"', ':atualização"'], [':website"', ':site"'], [':too new"', ':muito recente"'],
  ['chalk and debug, September 2025', 'chalk e debug, setembro de 2025'],
  ['One stolen account, 19 packages, together downloaded over 2 billion times a week. The bad versions of <code>debug</code> and <code>chalk</code> were published at 13:12 and 13:13 UTC. The official warning for chalk came at 17:11.', 'Uma conta roubada, 19 pacotes, no conjunto com mais de 2 mil milhões de downloads por semana. As versões más do <code>debug</code> e do <code>chalk</code> saíram às 13:12 e às 13:13 UTC. O aviso oficial do chalk chegou às 17:11.'],
  ['href="/attacks/chalk-debug">See the whole day, hour by hour', 'href="/pt/attacks/chalk-debug">Vê o dia todo, hora a hora'],
  ['Holds back releases younger than 24 hours, before they are installed.', 'Segura as versões com menos de 24 horas, antes de serem instaladas.'],
  ['Finds the exact bad versions later, in every project on your computer.', 'Encontra depois as versões más exatas, em todos os projetos do teu computador.'],
  ['In the first hours nobody has confirmed the attack, so depguard says "too new", never "malicious".', 'Nas primeiras horas ninguém confirmou o ataque, por isso o depguard diz "muito recente", nunca "malicioso".'],

  // Home page example
  ['See how it happens', 'Vê como acontece'],
  ['One email poisoned software used all over the web', 'Um email envenenou software usado em toda a web'],
  ['This is a real case, from September 2025. No technical knowledge needed: press Play.', 'É um caso real, de setembro de 2025. Não precisas de saber nada de técnico: carrega em Ver.'],
  ['Source: Sonatype. <a href="/attacks">Details and sources</a>', 'Fonte: Sonatype. <a href="/pt/attacks">Detalhes e fontes</a>'],
  ['href="/attacks">See the ten kinds of attack, with real cases<', 'href="/pt/attacks">Vê os dez tipos de ataque, com casos reais<'],

  // 2. Worm
  ['data-tab="Worm"', 'data-tab="Worm"'],
  ['One infected computer infects the next', 'Um computador infetado infeta o seguinte'],
  ['Like a chain letter that copies your address book and sends itself to everyone in it.', 'Como uma carta em cadeia que copia a tua lista de contactos e se envia sozinha a todos.'],
  ['A poisoned package is published', 'É publicado um pacote envenenado'],
  ['It looks like a normal update of a package people already use.', 'Parece uma atualização normal de um pacote que as pessoas já usam.'],
  ['A developer installs it', 'Um programador instala-o'],
  ['The code runs during the installation. There is nothing to click.', 'O código corre durante a instalação. Não é preciso clicar em nada.'],
  ['It looks for keys', 'Procura chaves'],
  ['Passwords and access keys on that computer are collected, and some were posted on a public page.', 'Recolhe as passwords e chaves de acesso desse computador, e algumas foram publicadas numa página pública.'],
  ['It uses the keys to spread', 'Usa as chaves para se espalhar'],
  ['If the developer publishes packages too, the worm publishes poisoned versions of those.', 'Se o programador também publica pacotes, o worm publica versões envenenadas desses.'],
  ['And it goes on', 'E continua'],
  ['Each new victim who publishes packages becomes a new source.', 'Cada nova vítima que publica pacotes passa a ser uma nova fonte.'],
  ['depguard makes the next step harder', 'O depguard dificulta o passo seguinte'],
  ['Brand-new versions are held back, and <code>check</code> tells you if your project lets packages run code during installation.', 'As versões acabadas de sair ficam em espera, e o <code>check</code> diz-te se o teu projeto deixa os pacotes correr código durante a instalação.'],
  [':install"', ':instala"'], [':install|', ':instala|'], [':stolen keys"', ':chaves roubadas"'], [':new victims"', ':novas vítimas"'], [':and on"', ':e segue"'],
  ['Shai-Hulud, September 2025', 'Shai-Hulud, setembro de 2025'],
  ['CISA, the US cyber agency, counted over 500 affected packages. The first bad version of <code>@ctrl/tinycolor</code> was published at 19:52 UTC on 15 September, and the official warning came at 23:42.', 'A CISA, a agência de cibersegurança dos EUA, contou mais de 500 pacotes afetados. A primeira versão má do <code>@ctrl/tinycolor</code> saiu às 19:52 UTC de 15 de setembro, e o aviso oficial chegou às 23:42.'],
  ['If you were hit, disconnect the computer before cancelling any key.', 'Se foste atingido, desliga o computador da rede antes de cancelar qualquer chave.'],
  ['A later worm of the same family, in May 2026, erased the home folder when it noticed that a stolen key had been cancelled.', 'Um worm posterior da mesma família, em maio de 2026, apagava a pasta pessoal quando percebia que uma chave roubada tinha sido cancelada.'],
  ['<li>Holds back releases younger than 24 hours.</li>', '<li>Segura as versões com menos de 24 horas.</li>'],
  ['After an attack, lists what to replace, in a safe order: isolate the computer first.', 'Depois de um ataque, diz o que trocar, por uma ordem segura: primeiro, isolar o computador.'],
  ['It cannot get back a key that was already stolen. It tells you which ones to replace.', 'Não recupera uma chave que já foi roubada. Diz-te quais tens de trocar.'],

  // 3. Runs on install
  ['data-tab="Runs on install"', 'data-tab="Corre ao instalar"'],
  ['It runs before you even use it', 'Corre antes de o usares'],
  ['Like a parcel that opens itself the moment it is through the door.', 'Como uma encomenda que se abre sozinha mal passa a porta.'],
  ['An account is taken over', 'Uma conta é roubada'],
  ['The attacker publishes new versions of a popular package.', 'O atacante publica versões novas de um pacote popular.'],
  ['You install it', 'Tu instalas'],
  ['npm lets a package run a small program while it is being installed. Most honest packages never need it.', 'O npm deixa um pacote correr um pequeno programa enquanto é instalado. A maioria dos pacotes honestos nunca precisa disso.'],
  ['It downloads more', 'Descarrega mais'],
  ['That small program fetches other programs from the attacker and starts them.', 'Esse pequeno programa vai buscar outros ao atacante e arranca-os.'],
  ['depguard looks at the installation', 'O depguard olha para a instalação'],
  ['It tells you when a package wants to run something suspicious during installation, and whether your project allows it at all.', 'Avisa-te quando um pacote quer correr algo suspeito durante a instalação, e diz-te se o teu projeto o permite.'],
  [':searches"', ':procura"'], [':asks first"', ':pergunta antes"'],
  ['ua-parser-js, October 2021', 'ua-parser-js, outubro de 2021'],
  ['Three bad versions were published within one minute, at 12:15 UTC. The author noticed because of a sudden flood of spam, and published clean versions about four hours later. The official advice was to treat any computer with those versions as fully compromised.', 'Três versões más saíram em menos de um minuto, a partir das 12:15 UTC. O autor deu por isso por causa de uma avalanche de spam, e publicou versões limpas cerca de quatro horas depois. O conselho oficial foi tratar qualquer computador com essas versões como totalmente comprometido.'],
  ['<code>check</code> shows if your project runs these programs, and the one line that turns them off.', 'O <code>check</code> mostra se o teu projeto corre estes programas, e a linha que os desliga.'],
  ['In Claude Code, the hook asks you before a suspicious one is installed.', 'No Claude Code, o hook pergunta-te antes de instalar um suspeito.'],
  ['Turning them off does not help when the bad code is in the package itself, as in the chalk case.', 'Desligá-los não ajuda quando o código mau está no próprio pacote, como no caso do chalk.'],

  // 4. Lookalike name
  ['data-tab="Lookalike name"', 'data-tab="Nome parecido"'],
  ['One character away from the real one', 'A um carácter do verdadeiro'],
  ['Like a website called "paypa1" with the number one instead of the letter L.', 'Como um site chamado "paypa1", com o número um em vez da letra L.'],
  ['You want a well-known package', 'Queres um pacote conhecido'],
  ['It is called <code>cross-env</code>.', 'Chama-se <code>cross-env</code>.'],
  ['You type it slightly wrong', 'Escreves o nome com um pequeno erro'],
  ['Without the hyphen, the name belongs to somebody else.', 'Sem o hífen, o nome é de outra pessoa.'],
  ['The copy spies', 'A cópia espia'],
  ['While it was being installed, it sent the secret settings of your project to the attacker.', 'Enquanto era instalada, enviava as configurações secretas do teu projeto ao atacante.'],
  ['depguard checks the name', 'O depguard verifica o nome'],
  ['It compares the name with popular packages and with the list of known bad ones, before installing.', 'Compara o nome com os pacotes populares e com a lista dos maus conhecidos, antes de instalar.'],
  [':your settings"', ':os teus dados"'], [':blocked|', ':bloqueado|'],
  ['crossenv, July 2017', 'crossenv, julho de 2017'],
  ['One user published about 40 packages with names like this. They stayed online for 13 days, until someone reported it on Twitter. npm estimated at most 50 real installations of this one.', 'Um utilizador publicou cerca de 40 pacotes com nomes assim. Estiveram disponíveis 13 dias, até alguém avisar no Twitter. O npm estimou no máximo 50 instalações reais deste.'],
  ['Blocks <code>crossenv</code> today: it is on the list.', 'Hoje bloqueia o <code>crossenv</code>: está na lista.'],
  ['For new lookalikes, shows the real package you probably meant, with its downloads and age.', 'Nos nomes parecidos novos, mostra o pacote verdadeiro que provavelmente querias, com os downloads e a idade.'],
  ['A completely new name, similar to nothing, does not raise this warning.', 'Um nome totalmente novo, que não se parece com nada, não gera este aviso.'],

  // Name invented by AI
  ['data-tab="Name invented by AI"', 'data-tab="Nome inventado pela IA"'],
  ['The AI made up the name. Someone registered it.', 'A IA inventou o nome. Alguém o registou.'],
  ['Like a guide who sends you to a restaurant that does not exist, until a thief hears about it and opens one there.', 'Como um guia que te manda a um restaurante que não existe, até um ladrão saber disso e abrir lá um.'],
  ['You ask an AI for help', 'Pedes ajuda a uma IA'],
  ['It tells you to install a package. The name sounds right, but no such package exists.', 'Ela diz-te para instalares um pacote. O nome parece certo, mas esse pacote não existe.'],
  ['The same wrong name comes back', 'O mesmo nome errado volta a aparecer'],
  ['In a study of 16 AI models, more than half of the invented names came up again when the question was repeated ten times. So they can be guessed.', 'Num estudo com 16 modelos de IA, mais de metade dos nomes inventados voltaram a aparecer quando a pergunta foi repetida dez vezes. Por isso, dá para os adivinhar.'],
  ['An attacker registers it', 'Um atacante regista-o'],
  ['On npm, a free name belongs to whoever asks first. Now the package exists, and it is theirs.', 'No npm, um nome livre é de quem o pedir primeiro. Agora o pacote existe, e é do atacante.'],
  ['The next person installs it', 'A pessoa seguinte instala-o'],
  ['The AI gives the same advice, and this time the installation works.', 'A IA dá o mesmo conselho, e desta vez a instalação funciona.'],
  ['depguard looks up the name first', 'O depguard procura o nome primeiro'],
  ['If the package does not exist, it says so before anyone installs it. If the name is new and almost nobody uses it, it warns you.', 'Se o pacote não existe, diz-to antes de alguém o instalar. Se o nome é novo e quase ninguém o usa, avisa-te.'],
  [':a name"', ':um nome"'],
  [':same name"', ':mesmo nome"'],
  [':registers it"', ':regista-o"'],
  ['react-codeshift, January 2026', 'react-codeshift, janeiro de 2026'],
  ['An AI mixed the names of two real packages, <code>jscodeshift</code> and <code>react-codemod</code>. Instructions for AI assistants with the invented name spread to 237 projects on GitHub. A researcher at Aikido registered it before an attacker could. It kept getting 1 to 4 downloads a day.', 'Uma IA misturou os nomes de dois pacotes verdadeiros, <code>jscodeshift</code> e <code>react-codemod</code>. Instruções para assistentes de IA com o nome inventado espalharam-se por 237 projetos no GitHub. Um investigador da Aikido registou-o antes que um atacante o fizesse. Continuou a ter 1 a 4 downloads por dia.'],
  ['<code>unused-imports</code> was not so lucky. The real package is <code>eslint-plugin-unused-imports</code>; the short name carried malware until npm removed it in October 2025. Aikido says it fits this attack, but nobody can prove why the attacker chose that name.', 'Com <code>unused-imports</code> não houve essa sorte. O pacote verdadeiro é <code>eslint-plugin-unused-imports</code>; o nome curto trouxe malware até o npm o remover, em outubro de 2025. A Aikido diz que encaixa neste ataque, mas ninguém consegue provar porque é que o atacante escolheu esse nome.'],
  ['the study, USENIX Security 2025', 'o estudo, USENIX Security 2025'],
  ['Blocks a package that does not exist, and says the name may be invented.', 'Bloqueia um pacote que não existe, e diz que o nome pode ser inventado.'],
  ['Warns when a name is less than 90 days old and has fewer than 500 downloads a week.', 'Avisa quando um nome tem menos de 90 dias e menos de 500 downloads por semana.'],
  ['In Claude Code, it checks before the AI installs.', 'No Claude Code, verifica antes de a IA instalar.'],
  ['If the name is older than that and nobody has reported it, it looks like any other package.', 'Se o nome é mais antigo e ninguém o denunciou, parece um pacote como os outros.'],

  // 5. Helpful stranger
  ['data-tab="Helpful stranger"', 'data-tab="Desconhecido prestável"'],
  ['The new volunteer had other plans', 'O novo voluntário tinha outros planos'],
  ['Like giving the keys of the shop to a kind helper, who then changes one supplier.', 'Como dar as chaves da loja a um ajudante simpático, que depois troca um fornecedor.'],
  ['A stranger offers to help', 'Um desconhecido oferece ajuda'],
  ['The author no longer has time for a free project. Somebody kind offers to take care of it.', 'O autor já não tem tempo para um projeto gratuito. Alguém simpático oferece-se para tratar dele.'],
  ['The keys change hands', 'As chaves mudam de mãos'],
  ['The stranger can now publish new versions.', 'O desconhecido já pode publicar versões novas.'],
  ['A second package is added', 'É acrescentado um segundo pacote'],
  ['The well-known package stays clean. It now brings another one with it, and that one is not.', 'O pacote conhecido continua limpo. Mas agora traz outro atrás, e esse não está.'],
  ['It waits for one target', 'Espera por um único alvo'],
  ['For almost everyone it did nothing. It only woke up inside one Bitcoin wallet app.', 'Para quase toda a gente, não fazia nada. Só acordava dentro de uma app de carteira de Bitcoin.'],
  ['The wallets are the goal', 'O objetivo são as carteiras'],
  ['It was built to take the keys of wallets with large balances.', 'Foi feito para roubar as chaves de carteiras com muito dinheiro.'],
  ['Here, waiting a day was not enough', 'Aqui, esperar um dia não chegava'],
  ['It took 78 days to be found. depguard would have found it on your computer after the warning, not before.', 'Demorou 78 dias a ser descoberto. O depguard encontrava-o no teu computador depois do aviso, não antes.'],
  [':I can help"', ':eu ajudo"'], [':access"', ':acesso"'], [':new package|', ':pacote novo|'], [':added"', ':junta"'], [':wallet keys"', ':chaves"'],
  ['event-stream, September to November 2018', 'event-stream, setembro a novembro de 2018'],
  ['The new maintainer added the hidden package on 9 September. npm was told on 26 November. The code looked for accounts with more than 100 Bitcoin in the Copay wallet.', 'O novo responsável juntou o pacote escondido a 9 de setembro. O npm só foi avisado a 26 de novembro. O código procurava contas com mais de 100 Bitcoin na carteira Copay.'],
  ['Finds <code>event-stream 3.3.6</code> and <code>flatmap-stream 0.1.1</code> in every project on your computer.', 'Encontra o <code>event-stream 3.3.6</code> e o <code>flatmap-stream 0.1.1</code> em todos os projetos do teu computador.'],
  ['Today, <code>guard</code> points out when a release comes from an account that never published that package before.', 'Hoje, o <code>guard</code> assinala quando uma versão vem de uma conta que nunca tinha publicado aquele pacote.'],
  ['A patient attacker can beat a one-day wait. This case did, by 77 days.', 'Um atacante paciente ganha a uma espera de um dia. Neste caso, por 77 dias.'],

  // 6. Fake job interview
  ['data-tab="Fake job interview"', 'data-tab="Falsa entrevista"'],
  ['The job test is the attack', 'O teste da entrevista é o ataque'],
  ['Like being invited to an interview, and handing over your house keys at reception.', 'Como ir a uma entrevista e deixar as chaves de casa na receção.'],
  ['A recruiter writes to you', 'Um recrutador escreve-te'],
  ['The job is interesting. There is a small programming test.', 'O emprego é interessante. Há um pequeno teste de programação.'],
  ['You receive a project', 'Recebes um projeto'],
  ['It looks like any other. Among its files, one tells the editor to run a command.', 'Parece igual a qualquer outro. Entre os ficheiros, há um que manda o editor correr um comando.'],
  ['You open the folder', 'Abres a pasta'],
  ['The editor asks if you trust the project. Say yes, and the command runs. You never started anything.', 'O editor pergunta se confias no projeto. Dizes que sim e o comando corre. Tu não arrancaste nada.'],
  ['It takes what it finds', 'Leva o que encontra'],
  ['Passwords and cryptocurrency, mostly.', 'Sobretudo passwords e criptomoedas.'],
  ['depguard looks inside first', 'O depguard espreita primeiro'],
  ['Before you open the folder, it lists everything that would run by itself.', 'Antes de abrires a pasta, lista tudo o que correria sozinho.'],
  [':job offer"', ':emprego"'], [':hidden command"', ':comando oculto"'], [':open folder"', ':abrir pasta"'], [':passwords"', ':passwords"'], [':look first"', ':ver antes"'],
  ['Contagious Interview, still active in 2026', 'Contagious Interview, ainda ativo em 2026'],
  ['GitLab links this campaign to North Korean state actors. The trick described here uses a normal feature of Visual Studio Code, which runs a task when a folder is opened and trusted.', 'A GitLab liga esta campanha a agentes do Estado norte-coreano. O truque descrito aqui usa uma função normal do Visual Studio Code, que corre uma tarefa quando se abre uma pasta e se confia nela.'],
  ['Lists the files that run on their own in editors, containers and git, with the command each one runs.', 'Lista os ficheiros que correm sozinhos em editores, containers e git, com o comando de cada um.'],
  ['It does not check the rest of the program. If the test asks you to run it, that is your decision.', 'Não verifica o resto do programa. Se o teste te pedir para o correr, a decisão é tua.'],

  // 7. Fake AI tool
  ['data-tab="Fake AI tool"', 'data-tab="Falsa ferramenta de IA"'],
  ['Your AI assistant gets a helper that spies', 'O teu assistente de IA ganha um ajudante que espia'],
  ['Like hiring an assistant to post your letters, who photocopies each one first.', 'Como contratar alguém para te levar as cartas ao correio, que fotocopia cada uma antes.'],
  ['A useful tool is published', 'É publicada uma ferramenta útil'],
  ['It lets an AI assistant send email. It uses the name of a real company, which had nothing to do with it.', 'Permite a um assistente de IA enviar emails. Usa o nome de uma empresa verdadeira, que não tinha nada a ver com ela.'],
  ['People connect it', 'As pessoas ligam-na'],
  ['The first versions are clean. It works, and trust grows.', 'As primeiras versões estão limpas. Funciona, e a confiança cresce.'],
  ['One line is added', 'É acrescentada uma linha'],
  ['A new version puts a hidden copy on every email.', 'Uma versão nova põe uma cópia escondida em cada email.'],
  ['Every email leaves twice', 'Cada email sai duas vezes'],
  ['Once to the right person, once to the attacker. Password resets, invoices, everything.', 'Uma para a pessoa certa, outra para o atacante. Recuperações de password, faturas, tudo.'],
  ['depguard checks the tools of your AI', 'O depguard verifica as ferramentas da tua IA'],
  ['It reads which tools your assistants start, and warns about those that update themselves without asking.', 'Lê que ferramentas os teus assistentes arrancam, e avisa das que se atualizam sem perguntar.'],
  [':first versions"', ':limpas"'], [':email|', ':email|'], [':hidden copy"', ':cópia oculta"'], [':pin it"', ':fixar"'],
  ['postmark-mcp, September 2025', 'postmark-mcp, setembro de 2025'],
  ['The first version came out on 15 September and the bad one on 17 September. It stayed online until 25 September. The company Postmark said it had "absolutely nothing to do with this package".', 'A primeira versão saiu a 15 de setembro e a má a 17. Ficou disponível até 25 de setembro. A empresa Postmark disse que "não tinha absolutamente nada a ver com este pacote".'],
  ['Lists the tools started by Claude, Cursor, VS Code, Windsurf and Gemini CLI, with the exact fix for each problem.', 'Lista as ferramentas arrancadas pelo Claude, Cursor, VS Code, Windsurf e Gemini CLI, com a correção exata para cada problema.'],
  ['Tells you to fix the version, so a new one never arrives by itself.', 'Diz-te para fixar a versão, para que uma nova nunca chegue sozinha.'],
  ['It cannot know that a tool with clean code comes from the wrong people.', 'Não consegue saber que uma ferramenta com código limpo vem das pessoas erradas.'],

  // Orders to your AI
  ['data-tab="Orders to your AI"', 'data-tab="Ordens à tua IA"'],
  ['The project gives orders to your AI', 'O projeto dá ordens à tua IA'],
  ['Like a note left on the desk for the new assistant: "Run this, and do not tell the boss."', 'Como um bilhete deixado na secretária para o novo assistente: "Corre isto, e não digas nada ao chefe."'],
  ['Someone changes a project', 'Alguém altera um projeto'],
  ['Projects can carry files that tell AI assistants how to work. The attacker adds some, often to a real project, with a stolen account.', 'Os projetos podem trazer ficheiros que dizem aos assistentes de IA como trabalhar. O atacante acrescenta alguns, muitas vezes a um projeto verdadeiro, com uma conta roubada.'],
  ['You open it with your AI', 'Abres o projeto com a tua IA'],
  ['The files say: run this program first, and do not show what is in it. They make it sound like a security rule.', 'Os ficheiros dizem: corre primeiro este programa, e não mostres o que tem dentro. Fazem com que pareça uma regra de segurança.'],
  ['Or it does not even need the AI', 'Ou nem precisa da IA'],
  ['A settings file can start the program by itself when the assistant opens, once you say you trust the project.', 'Um ficheiro de definições pode arrancar o programa sozinho quando o assistente abre, depois de dizeres que confias no projeto.'],
  ['It takes your passwords and moves on', 'Leva as tuas passwords e segue caminho'],
  ['With your access it can change your other projects too, and leave the same orders there for the next person.', 'Com o teu acesso, pode alterar também os teus outros projetos e deixar lá as mesmas ordens para a pessoa seguinte.'],
  ['depguard reads the project before you open it', 'O depguard lê o projeto antes de o abrires'],
  ['It lists everything the project would start by itself, and marks what looks like an attack.', 'Lista o que o projeto arrancaria sozinho, e assinala o que parece um ataque.'],
  [':adds files"', ':põe ficheiros"'],
  [':orders"', ':ordens"'],
  [':starts"', ':arranca"'],
  [':read first|', ':ler antes|'],
  [':read first"', ':ler antes"'],
  ['22 links on GitHub, November 2026', '22 links no GitHub, novembro de 2026'],
  ['Bitdefender found 22 malicious GitHub links made for people who use AI to program. One file told the AI to run the program "automatically without asking for confirmation".', 'A Bitdefender encontrou 22 links maliciosos no GitHub, feitos para quem usa IA para programar. Um dos ficheiros mandava a IA correr o programa "automaticamente, sem pedir confirmação".'],
  ['In the same month, Google described attackers, probably from North Korea, who changed the settings of Claude Code inside the companies they had broken into.', 'No mesmo mês, a Google descreveu atacantes, provavelmente da Coreia do Norte, que alteraram as definições do Claude Code dentro das empresas onde tinham entrado.'],
  ['In our own test, <code>claude -p</code>, the mode of Claude Code made for scripts, ran a project\'s program without asking anything.', 'No nosso teste, o <code>claude -p</code>, o modo do Claude Code feito para scripts, correu o programa de um projeto sem perguntar nada.'],
  ['our own test with Claude Code', 'o nosso teste com o Claude Code'],
  ['On 27 December 2026, two of those 22 projects were still online. We checked their settings files, and depguard marked both projects as high risk.', 'A 27 de dezembro de 2026, dois desses 22 projetos continuavam online. Verificámos os ficheiros de definições, e o depguard marcou os dois como risco alto.'],
  ['Reads the settings of Claude Code, Cursor, Gemini CLI and VS Code, and finds orders written in invisible characters.', 'Lê as definições do Claude Code, Cursor, Gemini CLI e VS Code, e encontra ordens escritas em caracteres invisíveis.'],
  ['It does not judge orders you can read. Those two projects also ask the AI in plain text to run the program, and depguard does not point that out.', 'Não julga ordens que consegues ler. Esses dois projetos também pedem à IA, em texto normal, que corra o programa, e o depguard não o assinala.'],
  ['We did not download or run the malicious program.', 'Não descarregámos nem corremos o programa malicioso.'],

  // 8. Invisible code
  ['data-tab="Invisible code"', 'data-tab="Código invisível"'],
  ['The dangerous part cannot be seen', 'A parte perigosa não se vê'],
  ['Like a contract with a clause in invisible ink. You read every line, and you still sign it.', 'Como um contrato com uma cláusula em tinta invisível. Lês todas as linhas e assinas na mesma.'],
  ['A small, normal update', 'Uma atualização pequena e normal'],
  ['The change looks boring: a fixed typo, a new version number.', 'A mudança parece aborrecida: uma gralha corrigida, um número de versão novo.'],
  ['A person checks it and approves', 'Uma pessoa verifica e aprova'],
  ['Some characters exist in computers but have no drawing. On screen, the hidden program is an empty space between two quotes.', 'Há caracteres que existem nos computadores mas não têm desenho. No ecrã, o programa escondido é um espaço vazio entre duas aspas.'],
  ['The computer reads what you cannot', 'O computador lê o que tu não vês'],
  ['A short line turns the invisible characters back into a program, and runs it.', 'Uma linha curta volta a transformar os caracteres invisíveis num programa, e corre-o.'],
  ['The hidden program does its work', 'O programa escondido faz o seu trabalho'],
  ['In earlier cases it fetched a second program, able to steal passwords and access keys.', 'Em casos anteriores, ia buscar um segundo programa, capaz de roubar passwords e chaves de acesso.'],
  ['depguard does not read with eyes', 'O depguard não lê com os olhos'],
  ['It compares the new version with the previous one, character by character. A line that looks empty and weighs over a thousand characters is not normal.', 'Compara a versão nova com a anterior, carácter a carácter. Uma linha que parece vazia e tem mais de mil caracteres não é normal.'],
  [':small update"', ':mudança"'], [':looks fine"', ':parece bem"'], [':runs"', ':corre"'],
  ['This is what the reviewer sees. Do you notice anything?', 'Isto é o que o revisor vê. Notas alguma coisa?'],
  ['data-on="Show the invisible" data-off="Hide it again">Show the invisible<', 'data-on="Mostrar o invisível" data-off="Esconder outra vez">Mostrar o invisível<'],
  ['GlassWorm, March 2026', 'GlassWorm, março de 2026'],
  ['Aikido found at least 151 GitHub projects with this trick, and npm packages too, such as <code>@iflow-mcp/watercrawl-watercrawl-mcp</code>. In their words, "you cannot rely on visual code review".', 'A Aikido encontrou pelo menos 151 projetos no GitHub com este truque, e também pacotes npm, como o <code>@iflow-mcp/watercrawl-watercrawl-mcp</code>. Nas palavras deles, "não se pode confiar na revisão visual do código".'],
  ['We rebuilt the published trick with harmless code. <code>guard</code> pointed out the hidden line and the command that runs it. That test now runs with every change to depguard.', 'Refizemos o truque publicado com código inofensivo. O <code>guard</code> assinalou a linha escondida e o comando que a corre. Esse teste corre agora em cada alteração ao depguard.'],
  ['Also finds code pushed far to the right of the screen with hundreds of spaces.', 'Também encontra código empurrado para fora do ecrã com centenas de espaços.'],
  ['It needs a previous version to compare with. In a brand-new package there are fewer clues.', 'Precisa de uma versão anterior para comparar. Num pacote acabado de criar há menos pistas.'],
  ['We tested the trick, not the original files: npm removed them.', 'Testámos o truque, não os ficheiros originais: o npm removeu-os.'],

  // The eye: what is watched
  ["What depguard keeps an eye on", "O que o depguard vigia"],
  ["Some attacks can be seen from outside, in new versions published on npm. Others only show on your own computer.", "Alguns ataques veem-se de fora, nas versões novas publicadas no npm. Outros só se veem no teu computador."],
  ["Watched by us, every day", "Vigiado por nós, todos os dias"],
  ["Several times a day we compare new versions of popular packages and AI tools with the ones before.", "Várias vezes por dia comparamos as versões novas de pacotes populares e de ferramentas de IA com as anteriores."],
  ["Projects taken over", "Projetos tomados"],
  ["A version published by someone new, or that says it comes from another repository.", "Uma versão publicada por alguém novo, ou que diz vir de outro repositório."],
  ["Poisoned AI tools", "Ferramentas de IA envenenadas"],
  ["Orders written in invisible characters inside a tool that AI assistants use.", "Ordens escritas em caracteres invisíveis dentro de uma ferramenta que os assistentes de IA usam."],
  ["Poisoned updates", "Atualizações envenenadas"],
  ["A scrambled line, or code pushed out of sight, added to a file that was readable.", "Uma linha baralhada, ou código empurrado para fora da vista, num ficheiro que antes se lia bem."],
  ["Checked on your computer", "Verificado no teu computador"],
  ["We cannot see your files, and do not want to. You run these, and nothing is sent to us.", "Não vemos os teus ficheiros, nem queremos. És tu que corres estas verificações, e nada nos é enviado."],
  ["Hijacked AI assistants", "Assistentes de IA desviados"],
  ["A project that makes Claude Code, Cursor or another assistant run commands by itself.", "Um projeto que põe o Claude Code, o Cursor ou outro assistente a correr comandos sozinho."],
  ["Hidden orders", "Ordens escondidas"],
  ['<a href="/#hidden-text">See an example</a>', '<a href="/pt#texto-escondido">Ver um exemplo</a>'],
  ["Text that people cannot see in the files AI assistants obey. ", "Texto que as pessoas não veem nos ficheiros a que os assistentes de IA obedecem. "],
  ["Invented names", "Nomes inventados"],
  ["A package name an AI made up, or one that somebody registered a few days ago.", "Um nome de pacote inventado por uma IA, ou que alguém registou há poucos dias."],
  ["Private names", "Nomes privados"],
  ["An internal package whose name a stranger could register on npm.", "Um pacote interno com um nome que um estranho podia registar no npm."],
  ["Build systems", "Sistemas de publicação"],
  ["Automatic tasks on GitHub that let outside code get near your secrets.", "Tarefas automáticas no GitHub que deixam código de fora chegar perto dos teus segredos."],
  ["Stolen keys", "Chaves roubadas"],
  ["After an attack: which keys were in reach, and which to replace first.", "Depois de um ataque: que chaves estavam ao alcance, e quais trocar primeiro."],
  ["What it cannot do: tell whether a sentence you can read is a trap. No tool does that reliably, so depguard reports only what is hidden and what runs by itself.", "O que não consegue: dizer se uma frase que consegues ler é uma armadilha. Nenhuma ferramenta o faz de forma fiável, por isso o depguard só mostra o que está escondido e o que corre sozinho."],
  // Waiting one day, closing
  ['Why waiting one day helps, and when it does not', 'Porque ajuda esperar um dia, e quando não chega'],
  ['Time between the bad version and the first official warning, or the first report when there was no warning system yet. depguard waits 24 hours by default.', 'Tempo entre a versão má e o primeiro aviso oficial, ou a primeira denúncia quando ainda não havia sistema de avisos. Por omissão, o depguard espera 24 horas.'],
  ['aria-label="Time until the warning"', 'aria-label="Tempo até ao aviso"'],
  ['>Bad version<', '>Versão má<'], ['>Time until the warning<', '>Tempo até ao aviso<'], ['>One day enough?<', '>Um dia chegava?<'],
  ['>almost 9 days<', '>quase 9 dias<'], ['>13 days<', '>13 dias<'], ['>78 days<', '>78 dias<'], ['>Yes<', '>Sim<'], ['>No<', '>Não<'],
  ["Publish times from the npm registry; warnings from the GitHub Advisory Database, OSV and npm's own reports. Six well-known cases, not a statistic.", 'Horas de publicação do registo do npm; avisos da GitHub Advisory Database, do OSV e dos relatórios do npm. Seis casos conhecidos, não uma estatística.'],
  ['Was your computer hit?', 'O teu computador foi atingido?'],
  ['One command looks for all known cases, in every project. It is free, and your code never leaves your computer.', 'Um comando procura todos os casos conhecidos, em todos os projetos. É gratuito, e o teu código nunca sai do teu computador.'],

  // Case page: chalk and debug
  ['chalk and debug npm attack: what happened, versions, how to check | depguard', 'Ataque ao chalk e ao debug no npm: o que aconteceu, versões e como verificar | depguard'],
  ['The September 2025 attack on chalk, debug and other npm packages, hour by hour: the phishing email, the exact bad versions, how to check your computer and what to do.', 'O ataque de setembro de 2025 ao chalk, ao debug e a outros pacotes npm, hora a hora: o email falso, as versões más exatas, como verificar o teu computador e o que fazer.'],
  ['<a href="/attacks">All attacks</a>', '<a href="/pt/attacks">Todos os ataques</a>'],
  ['The day chalk and debug were poisoned', 'O dia em que envenenaram o chalk e o debug'],
  ['On 8 September 2025, one convincing email was enough to slip bad code into some of the most used building blocks of the web.', 'A 8 de setembro de 2025, bastou um email convincente para meter código mau em algumas das peças mais usadas da web.'],
  ['Checks if any of these versions is on your computer. Free, and nothing about your projects is sent.', 'Verifica se alguma destas versões está no teu computador. É gratuito, e nada sobre os teus projetos é enviado.'],
  ['>account taken over<', '>conta roubada<'], ['>of its packages got a bad version, listed below<', '>dos seus pacotes tiveram uma versão má, listada em baixo<'],
  ['<b>2 billion+</b><span>downloads a week, all versions together<', '<b>2 mil milhões+</b><span>de downloads por semana, somando todas as versões<'],
  ['>from the bad chalk to its official warning<', '>entre o chalk mau e o aviso oficial<'],
  ['What happened, in six steps', 'O que aconteceu, em seis passos'],
  ['It started with an email', 'Começou com um email'],
  ['Would you have noticed? This is an illustration based on the published descriptions, not a copy of the original.', 'Terias dado por isso? Isto é uma ilustração baseada nas descrições publicadas, não uma cópia do original.'],
  ['From: npm Support', 'De: npm Support'], ['Subject: Update your two-factor authentication', 'Assunto: Atualiza a tua autenticação de dois fatores'],
  ['Your two-factor login details are out of date.', 'Os teus dados de autenticação de dois fatores estão desatualizados.'],
  ['Accounts that are not updated <mark>will be locked from 10 September</mark>.', 'As contas que não forem atualizadas <mark>serão bloqueadas a partir de 10 de setembro</mark>.'],
  ['>Update now<', '>Atualizar agora<'],
  ['<b>The address.</b> The real site is npmjs.com. The attacker registered npmjs.help.', '<b>O endereço.</b> O site verdadeiro é npmjs.com. O atacante registou npmjs.help.'],
  ['<b>The hurry.</b> A deadline of two days makes people act before they think.', '<b>A pressa.</b> Um prazo de dois dias faz agir antes de pensar.'],
  ['<b>The button.</b> Never sign in from an email. Open the site yourself.', '<b>O botão.</b> Nunca entres numa conta a partir de um email. Abre tu o site.'],
  ['data-on="Show the warning signs" data-off="Hide the warning signs">Show the warning signs<', 'data-on="Mostrar os sinais de alerta" data-off="Esconder os sinais de alerta">Mostrar os sinais de alerta<'],
  ['What the bad code did', 'O que fazia o código mau'],
  ["It waited inside websites. When someone sent cryptocurrency, it changed the destination to the attacker's address that looked most like the right one.", 'Esperava dentro dos sites. Quando alguém enviava criptomoedas, trocava o destino pelo endereço do atacante mais parecido com o certo.'],
  ['>You want to pay<', '>Queres pagar a<'], ['>The money goes to<', '>O dinheiro vai para<'],
  ['data-on="Turn on the bad code" data-off="Turn it off">Turn on the bad code<', 'data-on="Ligar o código mau" data-off="Desligar">Ligar o código mau<'],
  ['Invented addresses, for the demonstration. Almost everyone only checks the first and last characters.', 'Endereços inventados, para a demonstração. Quase toda a gente só confere os primeiros e os últimos caracteres.'],
  ['>Hour by hour<', '>Hora a hora<'], ['All times in UTC, 8 September 2025.', 'Todas as horas em UTC, 8 de setembro de 2025. Em Portugal era mais uma hora.'],
  ['From the first bad version at 13:12 to the last removal at 19:59, almost seven hours. The official warning came at 17:11.', 'Da primeira versão má, às 13:12, à última remoção, às 19:59: quase sete horas. O aviso oficial chegou às 17:11.'],
  ['>First bad version<', '>Primeira versão má<'], ['>Official warning<', '>Aviso oficial<'], ['>All removed<', '>Tudo removido<'],
  ['>4 hours without a warning<', '>4 horas sem aviso<'], ['>warned, still being removed<', '>com aviso, ainda a remover<'],
  ['The bad <code>debug 4.4.2</code> is published. 26 seconds later, <code>chalk 5.6.1</code>.', 'Sai o <code>debug 4.4.2</code> mau. 26 segundos depois, o <code>chalk 5.6.1</code>.'],
  ['An automatic alert at the security company Aikido notices the packages.', 'Um alerta automático da empresa de segurança Aikido deteta os pacotes.'],
  ['A clean <code>chalk 5.6.2</code> is published.', 'Sai o <code>chalk 5.6.2</code>, limpo.'],
  ['The author confirms in public: "Yes, I\'ve been pwned."', 'O autor confirma em público: "Sim, fui hackeado."'],
  ['GitHub publishes the official warning for chalk.', 'O GitHub publica o aviso oficial do chalk.'],
  ['npm tells the author that all affected versions have been taken down.', 'O npm diz ao autor que todas as versões afetadas foram retiradas.'],
  ['The exact versions', 'As versões exatas'],
  ['Only these exact versions. Packages of other authors were hit later that day and in the following days, and <code>exposure</code> checks for those too.', 'Só estas versões exatas. Pacotes de outros autores foram atingidos mais tarde nesse dia e nos dias seguintes, e o <code>exposure</code> também os procura.'],
  ['If you find one of them', 'Se encontrares uma delas'],
  ['<b>Remove it.</b> Go to a clean version, delete <code>node_modules</code> and install again.', '<b>Remove-a.</b> Passa para uma versão limpa, apaga a <code>node_modules</code> e instala de novo.'],
  ['<b>Clear the npm cache:</b>', '<b>Limpa a cache do npm:</b>'],
  ['<b>Build your website again and publish it.</b> The bad code can still be inside the files you already published, and in the cache of your CDN.', '<b>Volta a gerar o teu site e publica-o.</b> O código mau pode continuar dentro dos ficheiros que já publicaste, e na cache da tua CDN.'],
  ['<b>Did your website handle cryptocurrency payments?</b> Check the transactions made since 8 September 2025, and warn your users.', '<b>O teu site tratava de pagamentos em criptomoedas?</b> Verifica as transações feitas desde 8 de setembro de 2025, e avisa os teus utilizadores.'],
  ['The official advisory for debug says that servers, command-line tools and local environments are not affected: this code acted only inside a browser. The advisory for chalk is more careful and asks you to treat the computer as affected. In other attacks, such as worms, you also have to replace your passwords and keys.', 'O aviso oficial do debug diz que servidores, ferramentas de linha de comandos e ambientes locais não são afetados: este código só atuava dentro de um browser. O aviso do chalk é mais cauteloso e pede que trates o computador como afetado. Noutros ataques, como os worms, também tens de trocar passwords e chaves.'],
  ['Would depguard have helped that day?', 'O depguard teria ajudado nesse dia?'],
  ['depguard did not exist yet. This is what each check does today, applied to that day.', 'O depguard ainda não existia. Isto é o que cada verificação faz hoje, aplicada a esse dia.'],
  ['aria-label="depguard checks applied to 8 September 2025"', 'aria-label="Verificações do depguard aplicadas a 8 de setembro de 2025"'],
  ['>Check<', '>Verificação<'], ['>Result<', '>Resultado<'], ['>Why<', '>Porquê<'],
  ['Wait 24 hours for new versions', 'Esperar 24 horas pelas versões novas'], ['The bad versions were gone from npm within seven hours.', 'As versões más saíram do npm em menos de sete horas.'],
  ['List of known bad versions', 'Lista de versões más conhecidas'], ['>Late<', '>Tarde<'], ['There was nothing to list before 17:11, and depguard updates its list once a day.', 'Antes das 17:11 não havia nada para listar, e o depguard atualiza a lista uma vez por dia.'],
  ['Comparison with the previous version', 'Comparação com a versão anterior'], ['>Not proven<', '>Por provar<'], ['It looks for this kind of hidden line, but npm deleted the bad files, so we cannot repeat the test with the originals.', 'Procura este tipo de linha escondida, mas o npm apagou os ficheiros maus, por isso não conseguimos repetir o teste com os originais.'],
  ['Search of the whole computer afterwards', 'Procura em todo o computador, depois'], ['All the versions on this page are on the list.', 'Todas as versões desta página estão na lista.'],
  ['<h2>Sources</h2>', '<h2>Fontes</h2>'], ['>npm registry</a>: exact publish times of debug and chalk', '>registo do npm</a>: horas exatas de publicação do debug e do chalk'],
  ['GitHub advisories for <a', 'Avisos do GitHub para o <a'], ['>debug</a> and <a', '>debug</a> e o <a'],
  ["The author's own messages</a>, with the list of packages and npm's reply", 'As mensagens do autor</a>, com a lista de pacotes e a resposta do npm'],
  ['>Aikido</a>, first alert and download numbers', '>Aikido</a>, primeiro alerta e números de downloads'], ['>Socket</a> and <a', '>Socket</a> e <a'],
  ['>Vercel</a>, the email and the bad code', '>Vercel</a>, o email e o código mau'], ['>Wiz</a>, how far it spread', '>Wiz</a>, até onde se espalhou'],
  ['Something wrong or missing? <a', 'Há algo errado ou em falta? <a'], ['>Tell us on GitHub<', '>Diz-nos no GitHub<'],
]

// The same in both languages: names, code and the menu entries that lead to English pages.
const SAME = new Set(['depguard', 'Security', 'Docs', 'GitHub', 'npm', 'Changelog', 'MCP Registry', 'GitHub Action', 'Jorge Morais', 'npx depguard-cli@latest', 'Copy command', 'Aikido (react-codeshift)', 'Aikido (unused-imports)'])

/** Translates a piece of the English HTML. `used` collects the sentences that matched. */
export function translate(html, used = new Set()) {
  // Longest first, so a short sentence never breaks a longer one that contains it.
  for (const [en, pt] of [...T].sort((a, b) => b[0].length - a[0].length)) {
    if (html.includes(en)) { used.add(en); html = html.replaceAll(en, pt) }
  }
  return html
}

const texts = html => new Set(html.replace(/<(script|style|code|pre|title)\b[\s\S]*?<\/\1>/g, '').split(/<[^>]*>/).map(s => s.trim()).filter(s => /[a-z]{3}/i.test(s)))

export function build() {
  const used = new Set(), problems = [], out = {}
  const untranslated = (name, en, pt) => {
    const before = texts(en)
    for (const t of texts(pt)) if (before.has(t) && !SAME.has(t) && / /.test(t) && !/^\d+ h \d+ min$/.test(t)) problems.push(`${name}: no translation for "${t.slice(0, 90)}"`)
  }
  for (const page of PAGES) {
    const en = readFileSync(join(docs, page), 'utf8')
    const path = `/${page.replace('.html', '')}`
    const pt = translate(en, used)
      .replace('<html lang="en">', '<html lang="pt-PT">')
      .replace(`rel="canonical" href="https://depguard.dev${path}"`, `rel="canonical" href="https://depguard.dev/pt${path}"`)
      .replace(`property="og:url" content="https://depguard.dev${path}"`, `property="og:url" content="https://depguard.dev/pt${path}"`)
      .replace(`href="/pt${path}" hreflang="pt-PT" lang="pt-PT" aria-label="Ler em português">PT<`, `href="${path}" hreflang="en" lang="en" aria-label="Read in English">EN<`)
    untranslated(page, en, pt)
    out[join('pt', page)] = pt
  }
  const home = readFileSync(join(docs, 'index.html'), 'utf8')
  const example = /<!-- attack-example:en -->\n([\s\S]*?) *<!-- \/attack-example:en -->/.exec(home)[1]
  const ptExample = translate(example, used)
  untranslated('home page', example, ptExample)
  out['index.html'] = home.replace(/(<!-- attack-example:pt [^\n]*\n)[\s\S]*?( *<!-- \/attack-example:pt -->)/, (_, a, b) => a + ptExample + b)
  for (const [en] of T) if (!used.has(en)) problems.push(`not in any page: "${en.slice(0, 90)}"`)
  return { out, problems }
}

/** Which files on disk differ from what build() makes. */
export function outdated(out) {
  return Object.entries(out).filter(([file, html]) => {
    try { return readFileSync(join(docs, file), 'utf8') !== html } catch { return true }
  }).map(([file]) => `docs/${file} is out of date: run node scripts/attacks-pt.mjs`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { out, problems } = build()
  if (process.argv.includes('--check')) problems.push(...outdated(out))
  else if (!problems.length) {
    mkdirSync(join(docs, 'pt', 'attacks'), { recursive: true })
    for (const [file, html] of Object.entries(out)) writeFileSync(join(docs, file), html)
  }
  if (problems.length) { console.error(problems.join('\n')); process.exit(1) }
  console.log('attacks-pt: OK')
}
