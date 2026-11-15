// Launch Check fixture: a tiny Firebase app (public web config is public by design).
import { initializeApp } from 'firebase/app';
import { getFirestore, collection, getDocs, addDoc } from 'firebase/firestore';

const firebaseConfig = {
  apiKey: "AIzaSyLaunchFixture00000000000000000000",
  authDomain: "launch-shop-1a2b.firebaseapp.com",
  projectId: "launch-shop-1a2b",
};
const db = getFirestore(initializeApp(firebaseConfig));

export const listOrders = () => getDocs(collection(db, 'orders'));
export const listPosts = () => getDocs(collection(db, 'posts'));
export const me = (uid) => getDocs(collection(db, 'users'));
export const send = (m) => addDoc(collection(db, 'messages'), m);
