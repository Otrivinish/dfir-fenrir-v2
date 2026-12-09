import React from 'react'
import ReactDOM from 'react-dom/client'
import './styles/tokens.css'
import './styles/base.css'
import './styles/auth.css'
import './styles/shell.css'
import './styles/incidents.css'
import './styles/playbooks.css'
import './styles/settings.css'
import './styles/warroom.css'
import './styles/notifications.css'
import './styles/datetime-picker.css'
import './styles/readiness.css'
import './styles/session.css'
import './styles/timeline-export.css'
import './styles/focus.css'
import App from './App.jsx'

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
