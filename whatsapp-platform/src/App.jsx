import { useMemo, useState } from 'react'

const navigation = [
  { label: 'Overview', icon: 'grid' },
  { label: 'Inbox', icon: 'inbox', count: '8' },
  { label: 'Contacts', icon: 'users' },
  { label: 'Templates', icon: 'template' },
]

const management = [
  { label: 'Developers', icon: 'code' },
  { label: 'Settings', icon: 'settings' },
]

const conversations = [
  {
    id: 1,
    name: 'Ama Mensah',
    initials: 'AM',
    color: 'lilac',
    phone: '+233 24 555 0184',
    time: '10:42 am',
    preview: 'Perfect, I’ll take two of those.',
    unread: 2,
    topic: 'Order #8MD-2041',
    messages: [
      { from: 'them', text: 'Hi, is the woven basket still available?', time: '10:31 am' },
      { from: 'you', text: 'Yes! We have a few left in stock. Would you like us to reserve one for you?', time: '10:36 am' },
      { from: 'them', text: 'Perfect, I’ll take two of those.', time: '10:42 am' },
    ],
  },
  {
    id: 2,
    name: 'Kojo Owusu',
    initials: 'KO',
    color: 'peach',
    phone: '+233 20 611 9032',
    time: '9:58 am',
    preview: 'Thanks for the quick update!',
    unread: 0,
    topic: 'Delivery question',
    messages: [
      { from: 'them', text: 'Could you let me know when my order will arrive?', time: '9:48 am' },
      { from: 'you', text: 'Your order is on its way and should arrive by 2 pm today.', time: '9:54 am' },
      { from: 'them', text: 'Thanks for the quick update!', time: '9:58 am' },
    ],
  },
  {
    id: 3,
    name: 'Efua Boateng',
    initials: 'EB',
    color: 'mint',
    phone: '+233 55 206 4177',
    time: '9:21 am',
    preview: 'Can I see the other colours?',
    unread: 1,
    topic: 'Product question',
    messages: [
      { from: 'them', text: 'I love the ceramic cups. Can I see the other colours?', time: '9:21 am' },
    ],
  },
  {
    id: 4,
    name: 'Kofi’s Kitchen',
    initials: 'KK',
    color: 'blue',
    phone: '+233 27 180 7620',
    time: 'Yesterday',
    preview: 'We’d like to reorder for next week.',
    unread: 0,
    topic: 'New order',
    messages: [
      { from: 'them', text: 'We’d like to reorder for next week.', time: 'Yesterday' },
    ],
  },
]

const contacts = [
  { name: 'Ama Mensah', phone: '+233 24 555 0184', lastSeen: 'Today, 10:42 am', tags: ['Returning', 'Retail'] },
  { name: 'Kojo Owusu', phone: '+233 20 611 9032', lastSeen: 'Today, 9:58 am', tags: ['Retail'] },
  { name: 'Efua Boateng', phone: '+233 55 206 4177', lastSeen: 'Today, 9:21 am', tags: ['New customer'] },
  { name: 'Kofi’s Kitchen', phone: '+233 27 180 7620', lastSeen: 'Yesterday', tags: ['Wholesale'] },
]

const templates = [
  { name: 'Order confirmed', category: 'Utility', language: 'English', status: 'Approved', used: '128 sends' },
  { name: 'Out for delivery', category: 'Utility', language: 'English', status: 'Approved', used: '86 sends' },
  { name: 'We miss you', category: 'Marketing', language: 'English', status: 'In review', used: '—' },
]

function Icon({ name, size = 18 }) {
  const paths = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></>,
    inbox: <><rect x="3" y="4" width="18" height="16" rx="2" /><path d="M3 13h5l2 3h4l2-3h5" /></>,
    users: <><path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" /><circle cx="10" cy="7" r="4" /><path d="M20 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75" /></>,
    template: <><rect x="3" y="3" width="18" height="18" rx="2" /><path d="M7 8h10M7 12h10M7 16h6" /></>,
    code: <><path d="m8 17-5-5 5-5M16 7l5 5-5 5M14 4l-4 16" /></>,
    settings: <><circle cx="12" cy="12" r="3" /><path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.7 1l-.3 1.8h-2.8l-.3-1.8a8 8 0 0 1-1.7-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.7-1l.3-1.8h2.8l.3 1.8a8 8 0 0 1 1.7 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 1.9Z" transform="translate(-1 -1) scale(1.08)" /></>,
    search: <><circle cx="11" cy="11" r="7" /><path d="m20 20-4-4" /></>,
    bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9" /><path d="M10 21h4" /></>,
    chevron: <path d="m9 18 6-6-6-6" />,
    down: <path d="m7 10 5 5 5-5" />,
    plus: <><path d="M12 5v14M5 12h14" /></>,
    arrow: <><path d="M7 17 17 7M7 7h10v10" /></>,
    check: <path d="m5 12 4 4L19 6" />,
    message: <><path d="M21 11.5a8.4 8.4 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.4 8.4 0 0 1-3.8-.9L3 21l1.9-5.7a8.4 8.4 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.4 8.4 0 0 1 3.8-.9h.5a8.5 8.5 0 0 1 8 8v.5Z" /></>,
    clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
    send: <><path d="m22 2-7 20-4-9-9-4Z" /><path d="M22 2 11 13" /></>,
    filter: <><path d="M4 7h16M7 12h10m-7 5h4" /></>,
    dots: <><circle cx="5" cy="12" r="1" /><circle cx="12" cy="12" r="1" /><circle cx="19" cy="12" r="1" /></>,
    link: <><path d="M10 13a5 5 0 0 0 7.1 0l3-3A5 5 0 0 0 13 2.9l-1.7 1.7" /><path d="M14 11a5 5 0 0 0-7.1 0l-3 3A5 5 0 0 0 11 21.1l1.7-1.7" /></>,
    chart: <><path d="M3 3v18h18M18 17V9M13 17V5M8 17v-3" /></>,
    close: <><path d="m18 6-12 12M6 6l12 12" /></>,
  }

  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
      {paths[name]}
    </svg>
  )
}

function Avatar({ initials, color = 'mint', small = false }) {
  return <span className={`avatar avatar-${color}${small ? ' avatar-small' : ''}`}>{initials}</span>
}

function App() {
  const [activePage, setActivePage] = useState('Overview')
  const [showConnectDialog, setShowConnectDialog] = useState(false)
  const [selectedConversation, setSelectedConversation] = useState(1)
  const [search, setSearch] = useState('')
  const [draft, setDraft] = useState('')
  const [demoReplies, setDemoReplies] = useState({})
  const [notice, setNotice] = useState('')

  const currentConversation = conversations.find((conversation) => conversation.id === selectedConversation)
  const conversationMessages = [...(currentConversation?.messages ?? []), ...(demoReplies[selectedConversation] ?? [])]
  const filteredConversations = useMemo(
    () => conversations.filter((conversation) => `${conversation.name} ${conversation.preview}`.toLowerCase().includes(search.toLowerCase())),
    [search],
  )

  function showNotice(message) {
    setNotice(message)
    window.setTimeout(() => setNotice(''), 3200)
  }

  function sendDemoMessage(event) {
    event.preventDefault()
    if (!draft.trim()) return
    setDemoReplies((previous) => ({
      ...previous,
      [selectedConversation]: [...(previous[selectedConversation] ?? []), { from: 'you', text: draft.trim(), time: 'Just now', demo: true }],
    }))
    setDraft('')
    showNotice('Preview only — connect a WhatsApp number to send real messages.')
  }

  function pageTitle() {
    return activePage === 'Developers' ? 'Developer tools' : activePage
  }

  function renderOverview() {
    return (
      <>
        <section className="welcome-panel">
          <div className="welcome-copy">
            <span className="eyebrow">MONDAY, 12 MAY 2025</span>
            <h2>Good morning, Ama <span aria-hidden="true">✦</span></h2>
            <p>Here’s what’s happening with your conversations today.</p>
          </div>
          <div className="welcome-art" aria-hidden="true">
            <div className="art-ring art-ring-one" />
            <div className="art-ring art-ring-two" />
            <div className="art-chat"><Icon name="message" size={27} /></div>
            <span className="art-dot art-dot-one" />
            <span className="art-dot art-dot-two" />
          </div>
        </section>

        <section className="stats-grid" aria-label="Messaging statistics">
          <article className="stat-card">
            <div className="stat-top"><span>Messages sent</span><span className="stat-icon mint-icon"><Icon name="send" size={17} /></span></div>
            <strong>1,284</strong>
            <div className="stat-foot"><span className="trend"><Icon name="arrow" size={13} /> 12.8%</span><span>vs last 7 days</span></div>
            <div className="mini-bars" aria-hidden="true">{[26, 42, 34, 55, 39, 68, 51, 76, 62, 87, 72, 100].map((height, index) => <i key={index} style={{ height: `${height}%` }} />)}</div>
          </article>
          <article className="stat-card">
            <div className="stat-top"><span>Delivery rate</span><span className="stat-icon lavender-icon"><Icon name="check" size={17} /></span></div>
            <strong>98.6<span className="stat-unit">%</span></strong>
            <div className="stat-foot"><span className="trend"><Icon name="arrow" size={13} /> 2.4%</span><span>vs last 7 days</span></div>
            <div className="progress-track"><span style={{ width: '98.6%' }} /></div>
          </article>
          <article className="stat-card">
            <div className="stat-top"><span>Incoming conversations</span><span className="stat-icon peach-icon"><Icon name="inbox" size={17} /></span></div>
            <strong>346</strong>
            <div className="stat-foot"><span className="trend"><Icon name="arrow" size={13} /> 8.2%</span><span>vs last 7 days</span></div>
            <div className="sparkline" aria-hidden="true"><svg viewBox="0 0 180 32" preserveAspectRatio="none"><path d="M0 26 C17 24 18 12 34 15 S57 28 72 19 91 5 105 13 129 25 144 11 164 8 180 2" /></svg></div>
          </article>
          <article className="stat-card">
            <div className="stat-top"><span>Avg. response time</span><span className="stat-icon blue-icon"><Icon name="clock" size={17} /></span></div>
            <strong>4<span className="stat-unit">m</span> 32<span className="stat-unit">s</span></strong>
            <div className="stat-foot"><span className="trend"><Icon name="arrow" size={13} /> 16.3%</span><span>faster this week</span></div>
            <div className="response-line"><span /><span /><span /><span /><span /><span /><span /><span /><span /><span /></div>
          </article>
        </section>

        <section className="content-grid">
          <article className="panel activity-panel">
            <div className="panel-heading">
              <div><h3>Message activity</h3><p>Keep an eye on your message volume</p></div>
              <button className="select-button" onClick={() => showNotice('Showing the last 7 days in this preview.')}>Last 7 days <Icon name="down" size={14} /></button>
            </div>
            <div className="chart-legend"><span><i className="legend-dot sent-dot" /> Sent</span><span><i className="legend-dot received-dot" /> Received</span><strong>1,630 <small>total messages</small></strong></div>
            <div className="chart-wrap" role="img" aria-label="Sample message activity chart for the last seven days">
              <div className="chart-y-labels"><span>500</span><span>400</span><span>300</span><span>200</span><span>100</span><span>0</span></div>
              <div className="chart">
                <div className="chart-grid">{Array.from({ length: 6 }, (_, index) => <i key={index} />)}</div>
                <div className="chart-bars">{[
                  [45, 28], [59, 39], [52, 33], [78, 47], [65, 36], [88, 52], [73, 43],
                ].map(([sent, received], index) => <div className="bar-pair" key={index}><i style={{ height: `${sent}%` }} /><i style={{ height: `${received}%` }} /></div>)}</div>
              </div>
            </div>
            <div className="chart-x-labels"><span>Tue, 06</span><span>Wed, 07</span><span>Thu, 08</span><span>Fri, 09</span><span>Sat, 10</span><span>Sun, 11</span><span>Mon, 12</span></div>
          </article>
          <article className="panel setup-panel">
            <div className="panel-heading">
              <div><h3>Get started</h3><p>Your workspace setup</p></div>
              <span className="setup-count">2 of 4</span>
            </div>
            <div className="setup-progress"><span /></div>
            <div className="setup-list">
              <div className="setup-item done"><span className="setup-check"><Icon name="check" size={13} /></span><div><strong>Create your workspace</strong><small>Workspace is ready to go</small></div></div>
              <div className="setup-item done"><span className="setup-check"><Icon name="check" size={13} /></span><div><strong>Invite your team</strong><small>2 teammates have joined</small></div></div>
              <button className="setup-item setup-action" onClick={() => setShowConnectDialog(true)}><span className="setup-number">3</span><div><strong>Connect a WhatsApp number</strong><small>Link your Meta Business account</small></div><Icon name="chevron" size={16} /></button>
              <button className="setup-item setup-action" onClick={() => setActivePage('Templates')}><span className="setup-number">4</span><div><strong>Set up a message template</strong><small>Start a conversation with a template</small></div><Icon name="chevron" size={16} /></button>
            </div>
            <button className="text-link" onClick={() => setShowConnectDialog(true)}>Continue setup <Icon name="arrow" size={14} /></button>
          </article>
        </section>

        <section className="panel recent-panel">
          <div className="panel-heading">
            <div><h3>Recent conversations</h3><p>A glimpse of what your customers are saying</p></div>
            <button className="text-link" onClick={() => setActivePage('Inbox')}>Open inbox <Icon name="arrow" size={14} /></button>
          </div>
          <div className="conversation-table">
            <div className="table-row table-head"><span>CONTACT</span><span>LAST MESSAGE</span><span>TIME</span><span>STATUS</span><span /></div>
            {conversations.slice(0, 3).map((conversation) => (
              <button className="table-row conversation-row" key={conversation.id} onClick={() => { setSelectedConversation(conversation.id); setActivePage('Inbox') }}>
                <span className="contact-cell"><Avatar initials={conversation.initials} color={conversation.color} small /><strong>{conversation.name}</strong></span>
                <span className="last-message">{conversation.preview}</span><span className="table-time">{conversation.time}</span>
                <span>{conversation.unread ? <i className="unread-tag">{conversation.unread} new</i> : <i className="read-tag">Replied</i>}</span>
                <Icon name="chevron" size={15} />
              </button>
            ))}
          </div>
        </section>
      </>
    )
  }

  function renderInbox() {
    return (
      <section className="inbox-layout panel">
        <aside className="inbox-list">
          <div className="inbox-list-heading"><div><h3>Conversations</h3><span>8 open</span></div><button className="icon-button" aria-label="Filter conversations" onClick={() => showNotice('Conversation filters are part of the next release.')}><Icon name="filter" /></button></div>
          <label className="search-field"><Icon name="search" size={17} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search conversations" /></label>
          <div className="inbox-filters"><button className="filter-active">All <span>8</span></button><button onClick={() => showNotice('Unread filter preview')}>Unread</button><button onClick={() => showNotice('Assigned filter preview')}>Assigned</button></div>
          <div className="inbox-threads">
            {filteredConversations.map((conversation) => (
              <button className={`thread-item${selectedConversation === conversation.id ? ' thread-selected' : ''}`} key={conversation.id} onClick={() => setSelectedConversation(conversation.id)}>
                <Avatar initials={conversation.initials} color={conversation.color} />
                <span className="thread-copy"><span><strong>{conversation.name}</strong><time>{conversation.time}</time></span><small>{conversation.preview}</small><em>{conversation.topic}</em></span>
                {conversation.unread > 0 && <b className="unread-count">{conversation.unread}</b>}
              </button>
            ))}
            {filteredConversations.length === 0 && <p className="empty-search">No conversations match that search.</p>}
          </div>
        </aside>
        <div className="chat-pane">
          {currentConversation && <>
            <header className="chat-header"><div className="chat-person"><Avatar initials={currentConversation.initials} color={currentConversation.color} /><div><strong>{currentConversation.name}</strong><small>{currentConversation.phone}</small></div></div><div className="chat-actions"><span className="open-window"><i /> 24-hour window open</span><button className="icon-button" aria-label="Conversation actions" onClick={() => showNotice('Conversation actions are coming soon.')}><Icon name="dots" /></button></div></header>
            <div className="chat-topic"><span>{currentConversation.topic}</span><button onClick={() => showNotice('Contact details are part of the next release.')}>View details <Icon name="arrow" size={13} /></button></div>
            <div className="messages-area"><div className="day-divider"><span>Today</span></div>
              {conversationMessages.map((message, index) => <div className={`message-line${message.from === 'you' ? ' message-outgoing' : ''}`} key={`${selectedConversation}-${index}`}><div className="message-bubble"><p>{message.text}</p><small>{message.time}{message.from === 'you' && <Icon name="check" size={12} />}</small>{message.demo && <em>Preview only</em>}</div></div>)}
            </div>
            <form className="composer" onSubmit={sendDemoMessage}><div className="composer-tools"><button type="button" onClick={() => showNotice('Attachments are unavailable in preview mode.')} aria-label="Attach file"><Icon name="plus" /></button><input value={draft} onChange={(event) => setDraft(event.target.value)} placeholder="Type a message..." aria-label="Type a message" /><button type="button" className="template-shortcut" onClick={() => setActivePage('Templates')}>Use template</button><button className="send-button" type="submit" disabled={!draft.trim()} aria-label="Send preview message"><Icon name="send" size={17} /></button></div><p>Preview mode · Messages are not sent to WhatsApp</p></form>
          </>}
        </div>
      </section>
    )
  }

  function renderContacts() {
    return <section className="panel page-panel"><div className="panel-heading"><div><h3>Your contacts</h3><p>People who have messaged your WhatsApp business number</p></div><button className="primary-button" onClick={() => showNotice('Contact import is coming soon.')}><Icon name="plus" size={16} /> Import contacts</button></div><label className="search-field contacts-search"><Icon name="search" size={17} /><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search contacts" /></label><div className="conversation-table"><div className="table-row table-head contact-grid"><span>CONTACT</span><span>PHONE</span><span>LAST ACTIVE</span><span>TAGS</span></div>{contacts.filter((contact) => `${contact.name} ${contact.phone}`.toLowerCase().includes(search.toLowerCase())).map((contact, index) => <div className="table-row contact-grid contact-data-row" key={contact.phone}><span className="contact-cell"><Avatar initials={contact.name.split(' ').map((part) => part[0]).join('').slice(0, 2)} color={['lilac', 'peach', 'mint', 'blue'][index % 4]} small /><strong>{contact.name}</strong></span><span className="table-time">{contact.phone}</span><span className="table-time">{contact.lastSeen}</span><span className="tag-list">{contact.tags.map((tag) => <i key={tag}>{tag}</i>)}</span></div>)}</div><div className="table-footer">Showing {contacts.length} sample contacts <span>Sample data</span></div></section>
  }

  function renderTemplates() {
    return <section className="panel page-panel"><div className="panel-heading"><div><h3>Message templates</h3><p>Approved templates let you start conversations outside the 24-hour service window.</p></div><button className="primary-button" onClick={() => showNotice('Template creation will be available after connecting Meta.')}><Icon name="plus" size={16} /> New template</button></div><div className="template-note"><span className="note-icon"><Icon name="template" /></span><p>Templates are reviewed by Meta before they can be used. Keep your messages useful, clear, and expected by the recipient.</p><button onClick={() => showNotice('Meta template guidelines will be linked here.')}>Learn more <Icon name="arrow" size={13} /></button></div><div className="conversation-table template-table"><div className="table-row table-head template-grid"><span>TEMPLATE NAME</span><span>CATEGORY</span><span>LANGUAGE</span><span>STATUS</span><span>USAGE</span></div>{templates.map((template) => <div className="table-row template-grid template-data-row" key={template.name}><span><strong>{template.name}</strong><small>Last edited May 08, 2025</small></span><span className="table-time">{template.category}</span><span className="table-time">{template.language}</span><span><i className={template.status === 'Approved' ? 'approved-tag' : 'review-tag'}>{template.status}</i></span><span className="table-time">{template.used}</span></div>)}</div></section>
  }

  function renderDevelopers() {
    return <section className="developer-grid"><div className="panel page-panel developer-main"><div className="panel-heading"><div><h3>Build with the API</h3><p>Send WhatsApp messages from your app with a few lines of code.</p></div><span className="coming-chip">Coming soon</span></div><div className="api-preview"><div className="code-top"><span><i /> <i /> <i /></span><small>send-message.js</small><button onClick={() => showNotice('Code sample copied (preview).')}>Copy</button></div><pre><code><span className="code-purple">const</span> response = <span className="code-purple">await</span> fetch(<span className="code-green">'https://api.relay.example/v1/messages'</span>, {'{'}{'\n'}  method: <span className="code-green">'POST'</span>,{'\n'}  headers: {'{'}{'\n'}    <span className="code-green">'Authorization'</span>: <span className="code-green">'Bearer YOUR_API_KEY'</span>,{'\n'}    <span className="code-green">'Content-Type'</span>: <span className="code-green">'application/json'</span>{'\n'}  {'}'},{'\n'}  body: JSON.stringify({'{'}{'\n'}    to: <span className="code-green">'+233245550184'</span>,{'\n'}    type: <span className="code-green">'text'</span>,{'\n'}    text: {'{'} body: <span className="code-green">'Hello from Relay!'</span> {'}'}{'\n'}  {'}'}){'\n'}{'}'})</code></pre></div><button className="secondary-button" onClick={() => showNotice('API reference is being prepared for the first release.')}>Explore API reference <Icon name="arrow" size={14} /></button></div><div className="panel page-panel api-key-card"><div className="key-icon"><Icon name="code" size={20} /></div><h3>API keys</h3><p>Create a secure key to connect your apps and services.</p><div className="key-placeholder"><span>••••••••••••••••</span><small>Not connected</small></div><button className="primary-button full-button" onClick={() => showNotice('API keys will be enabled after secure account setup is ready.')}>Create API key</button><small className="security-copy">Your keys will only be shown once and stored securely.</small></div></section>
  }

  function renderSettings() {
    return <section className="panel page-panel settings-panel"><div className="panel-heading"><div><h3>Workspace settings</h3><p>Manage your business profile and workspace preferences.</p></div></div><div className="settings-row"><div className="settings-icon"><Icon name="users" /></div><div><strong>Workspace profile</strong><small>Business name, region, and workspace details</small></div><button className="secondary-button" onClick={() => showNotice('Workspace editing is not enabled in preview mode.')}>Manage</button></div><div className="settings-row"><div className="settings-icon"><Icon name="link" /></div><div><strong>WhatsApp connection</strong><small>Link your Meta Business account and phone number</small></div><button className="secondary-button" onClick={() => setShowConnectDialog(true)}>Set up</button></div><div className="settings-row"><div className="settings-icon"><Icon name="users" /></div><div><strong>Team members</strong><small>2 members · invite teammates and set permissions</small></div><button className="secondary-button" onClick={() => showNotice('Team management is coming soon.')}>Manage</button></div><div className="settings-row"><div className="settings-icon"><Icon name="chart" /></div><div><strong>Plan &amp; billing</strong><small>View your subscription and message usage</small></div><button className="secondary-button" onClick={() => showNotice('Billing will be available when plans launch.')}>View plan</button></div></section>
  }

  function renderPage() {
    switch (activePage) {
      case 'Inbox': return renderInbox()
      case 'Contacts': return renderContacts()
      case 'Templates': return renderTemplates()
      case 'Developers': return renderDevelopers()
      case 'Settings': return renderSettings()
      default: return renderOverview()
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a className="brand" href="#" aria-label="Relay overview" onClick={(event) => { event.preventDefault(); setActivePage('Overview') }}><span className="brand-mark"><Icon name="message" size={20} /></span><span className="brand-name">relay<span className="brand-period">.</span></span></a>
        <button className="workspace-switcher" aria-label="Switch workspace: 8 Market Days" onClick={() => showNotice('Workspace switching will be enabled with account setup.')}><span className="workspace-avatar">8</span><span className="workspace-copy"><small>WORKSPACE</small><strong>8 Market Days</strong></span><Icon name="down" size={15} /></button>
        <div className="sidebar-label">WORKSPACE</div>
        <nav className="main-nav" aria-label="Main navigation">
          {navigation.map((item) => <button key={item.label} aria-label={item.label} className={`nav-link${activePage === item.label ? ' nav-active' : ''}`} onClick={() => { setActivePage(item.label); setSearch('') }}><Icon name={item.icon} size={18} /><span>{item.label}</span>{item.count && <i className="nav-count">{item.count}</i>}</button>)}
        </nav>
        <div className="sidebar-label management-label">MANAGE</div>
        <nav className="main-nav" aria-label="Management">
          {management.map((item) => <button key={item.label} aria-label={item.label} className={`nav-link${activePage === item.label ? ' nav-active' : ''}`} onClick={() => setActivePage(item.label)}><Icon name={item.icon} size={18} /><span>{item.label}</span>{item.label === 'Developers' && <i className="soon-dot" />}</button>)}
        </nav>
        <div className="sidebar-spacer" />
        <button className="help-card" onClick={() => showNotice('Help centre is coming soon.')}><span className="help-icon">?</span><span><strong>Need a hand?</strong><small>Visit our help centre</small></span><Icon name="arrow" size={14} /></button>
        <button className="user-profile" onClick={() => showNotice('Profile settings are coming soon.')}><Avatar initials="AM" color="lilac" /><span><strong>Ama Mensah</strong><small>Workspace admin</small></span><Icon name="dots" size={17} /></button>
      </aside>

      <main className="main-area">
        <header className="topbar"><div className="breadcrumbs"><span>8 Market Days</span><Icon name="chevron" size={13} /><strong>{pageTitle()}</strong></div><div className="topbar-actions"><span className="preview-pill"><i /> Preview workspace</span><button className="icon-button notification-button" aria-label="Notifications" onClick={() => showNotice('You’re all caught up.')}><Icon name="bell" size={19} /><i /></button><span className="top-divider" /><button className="top-avatar" aria-label="Account menu" onClick={() => showNotice('Profile settings are coming soon.')}>AM</button></div></header>
        <div className="page-content">
          {activePage === 'Overview' && <div className="page-heading"><div><span className="eyebrow">YOUR BUSINESS AT A GLANCE</span><h1>Overview</h1></div><button className="date-button" onClick={() => showNotice('Showing data for May 06 – May 12, 2025.')}><Icon name="clock" size={15} /> May 06 – May 12, 2025 <Icon name="down" size={14} /></button></div>}
          {activePage !== 'Overview' && <div className="page-heading"><div><span className="eyebrow">8 MARKET DAYS WORKSPACE</span><h1>{pageTitle()}</h1></div>{activePage === 'Inbox' && <button className="primary-button" onClick={() => setShowConnectDialog(true)}><Icon name="link" size={16} /> Connect WhatsApp</button>}</div>}
          {activePage === 'Overview' && <div className="preview-banner"><span className="banner-spark">✦</span><span><strong>This is a preview workspace.</strong> Sample numbers and conversations are shown. Connect Meta to use real WhatsApp data.</span><button onClick={() => setShowConnectDialog(true)}>Connect WhatsApp <Icon name="arrow" size={13} /></button><button className="banner-close" aria-label="Dismiss preview notice" onClick={(event) => event.currentTarget.parentElement.remove()}><Icon name="close" size={15} /></button></div>}
          {renderPage()}
          <footer className="page-footer"><span>© 2025 Relay</span><span>Built for business conversations <i>✦</i></span><button onClick={() => showNotice('Privacy and terms will be published before launch.')}>Privacy · Terms</button></footer>
        </div>
      </main>

      {notice && <div className="toast" role="status"><span className="toast-check"><Icon name="check" size={14} /></span>{notice}<button aria-label="Dismiss notification" onClick={() => setNotice('')}><Icon name="close" size={14} /></button></div>}
      {showConnectDialog && <div className="modal-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) setShowConnectDialog(false) }}><section className="connect-modal" role="dialog" aria-modal="true" aria-labelledby="connect-title"><button className="modal-close icon-button" aria-label="Close dialog" onClick={() => setShowConnectDialog(false)}><Icon name="close" /></button><span className="modal-icon"><Icon name="link" size={23} /></span><span className="eyebrow">WHATSAPP BUSINESS PLATFORM</span><h2 id="connect-title">Connect your WhatsApp</h2><p>Link your Meta Business account to bring real conversations into this workspace. You’ll need an eligible business account and a phone number.</p><div className="connect-steps"><div><span>1</span><p><strong>Prepare your Meta account</strong><small>Have admin access to your Meta Business Portfolio.</small></p></div><div><span>2</span><p><strong>Complete Meta sign-up</strong><small>Approve the requested business and messaging permissions.</small></p></div><div><span>3</span><p><strong>Choose a number</strong><small>Register a phone number for this workspace.</small></p></div></div><div className="modal-note"><Icon name="settings" size={16} /><span>Meta Embedded Signup is not configured in this preview yet. No account will be connected.</span></div><button className="primary-button full-button" onClick={() => setShowConnectDialog(false)}>Got it</button><small className="modal-footnote">We’ll never ask you to share your Meta password with us.</small></section></div>}
    </div>
  )
}

export default App
