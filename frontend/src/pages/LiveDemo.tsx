import React from 'react';
import { ScenarioWorkbenchView } from './ScenarioWorkbenchView';

export const LiveDemo: React.FC = () => {
  return <ScenarioWorkbenchView isPublicDemo={true} />;
};

export default LiveDemo;
