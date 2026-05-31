import axios from 'axios';

const API_URL = 'http://localhost:8000/api';

const api = axios.create({
  baseURL: API_URL,
  headers: {
    'Content-Type': 'application/json',
  }
});

export const getDashboardData = async () => {
  const response = await api.get('/dashboard');
  return response.data;
};

export const getHoneypots = async () => {
  const response = await api.get('/honeypots');
  return response.data;
};

export const toggleHoneypot = async (id, action) => {
  const response = await api.post(`/honeypots/${id}/${action}`);
  return response.data;
};

export const blockIp = async (ip) => {
  const response = await api.post('/block', { ip });
  return response.data;
};

export const getAttacks = async (params = {}) => {
  const response = await api.get('/attacks', { params });
  return response.data;
};

export const submitFeedback = async (id, label) => {
  const response = await api.post(`/attacks/${id}/feedback`, { correct_label: label });
  return response.data;
};

export default api;
