import { useEffect } from 'react';
import { AuthPage } from './components/AuthPage';
import { ChatPage } from './components/ChatPage';
import { useObscura } from './hooks/useObscura';

export default function App() {
  const obscura = useObscura();

  useEffect(() => { void obscura.connect(); }, []);
  useEffect(() => () => obscura.disconnect(), []);

  if (!obscura.session) {
    return <AuthPage key="auth" connection={obscura.connection} busy={obscura.busy} error={obscura.error} onSubmit={obscura.authenticate} onRetry={obscura.connect} />;
  }

  return <ChatPage session={obscura.session} conversations={obscura.conversations} connection={obscura.connection} busy={obscura.busy} error={obscura.error} onRefresh={obscura.refresh} onLogout={obscura.logout} onCreateConversation={obscura.createConversation} />;
}
