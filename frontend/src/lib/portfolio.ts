export const portfolio = import.meta.env.VITE_PORTFOLIO === 'true' && !import.meta.env.VITE_API_URL?.trim();

export const openRepository = () => {
  window.location.assign('https://github.com/Panda-PO-IITian/Packet-Patrol#run-the-demo');
};
