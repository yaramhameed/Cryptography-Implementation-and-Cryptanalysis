import math
import os
mod=26
alphabet = "abcdefghijklmnopqrstuvwxyz"
#with open("Assignment #3/Affine_CiphertextII.txt",'r')as f:
        #ciphertext=f.read()
COMMON_WORDS = [
    "the","and","ing","her","ion","ent","tha","ere","tio","for",
    "nde","has","nce","tis","oft","sth","men"
]
def trigram_score(text) :
        text = text.lower()
        score = 0
        for tg in COMMON_WORDS:
            score += text.count(tg)
        return score    



class affine:
    def __init__(self,ciphertext):
        ct=''
        for i in ciphertext:
            if i.isalpha():
                ct+=i.lower()
        self.ciphertext=ct
        
    def gcd(self,a,b):
        if b==0:
            return a ,1,0
        g,x1,y1 = self.gcd(b , a % b)
        x11=x1 - (a // b) * y1
        return g , y1, x11
    

    def affine_decrypt(self,ciphertext,a,b):
        a %= mod
        g, x, _ = self.gcd(a, mod)
        if g != 1:
          return None
        a_invers= x % mod
        if a_invers is None:
            return None
        list=[]
        for ch in ciphertext:
            if ch.isalpha():
                y=ord(ch) - ord('a')
                x= (a_invers*(y-b)) % mod
                list.append(chr((x % mod) + ord('a')))
            else:
                list.append(' ') 

        return ''.join(list)    
    def break_affine(self,ciphertext):
        ciphertext=ciphertext.lower()
        best_score=-1
        best_plaintext=None
        best_key=None

        for a in range(mod):
            if math.gcd(a,mod)!=1:
                continue
            for b in range(mod):
                plaintext=self.affine_decrypt(ciphertext,a,b)
                if plaintext is None:
                    continue
                score=trigram_score(plaintext)
                if score>best_score:
                    best_score=score
                    best_key=(a,b)
                    best_plaintext=plaintext
        return best_key,best_plaintext                

class Hill:
    def __init__(self,ciphertext):
        ct=""
        for ch in ciphertext:
            if ch.isalpha():
                ct+=ch.lower()
        self.ct=ct 
    def text(self, arr ):
        out =''
        for x in arr:
            out+=chr((x%26)+ord('a'))
        return out  
    def gcd(self,a,b):
        if b==0:
            return a ,1, 0
        g, x1,y1=self.gcd(b,a%b)
        x11=x1-(a//b)*y1  
        return g, y1,x11  
    def inv(self,a):
        a%=mod
        g,x,_=self.gcd(a,mod)
        if g!=1:
            return None
        return x%mod
    def det(self,M):
        a,b,c=M[0]
        d,e,f=M[1]
        g,h,i=M[2]
        return a*(e*i-f*h)-b*(d*i-f*g)+c*(d*h-e*g)
    def adj(self,M):
        a,b,c=M[0]
        d,e,f=M[1]
        g,h,i=M[2]
        return[
            [(e*i - f*h),-(b*i - c*h),(b*f - c*e)],
            [-(d*i - f*g),(a*i - c*g),-(a*f - c*d)],
            [(d*h - e*g),-(a*h - b*g),(a*e - b*d)]            
        ]
    def blocks(self,arr):
        block=[]
        i=0
        while i+2 < len(arr):
            block.append([arr[i],arr[i+1],arr[i+2]])
            i+=3
        return block 
    def matrix(self,a0,a1,a2):
        return [
            [a0[0],a1[0],a2[0]],
            [a0[1],a1[1],a2[1]],
            [a0[2],a1[2],a2[2]]
        ]
    
    def invers(self,M):
        detM=self.det(M)%mod
        invers_det=self.inv(detM)
        if invers_det is None:
            return None
        adjM=self.adj(M)
        inv=[]
        for r in range(3):
            row=[]
            for c in range(3):
                row.append((invers_det*adjM[r][c])%mod)
            inv.append(row)    

        return inv
    def multi(self , a, b):
        result=[[0]*3 for i in range(3)]
        for i in range(3):
            for j in range(3):
                d=0
                for k in range(3):
                    d+=a[i][k]*b[k][j]
                result[i][j]=d % mod
        return result
    
    def multi3v(self,a,v):
        return[
            (a[0][0]*v[0] + a[0][1]*v[1] + a[0][2]*v[2]) % 26,
            (a[1][0]*v[0] + a[1][1]*v[1] + a[1][2]*v[2]) % 26,
            (a[2][0]*v[0] + a[2][1]*v[1] + a[2][2]*v[2]) % 26
        ]            
       

    def Hill_Break(self,plaintext):
        #break with plaintext
        pt=""
        for p in plaintext:
            if p.isalpha():
                pt+=p.lower()
        p_num= [ord(c) - ord('a') for c in pt]   
        c_num= [ord(c) - ord('a') for c in self.ct]
        p_blocks=self.blocks(p_num)
        c_blocks=self.blocks(c_num)
        for i in range(len(p_blocks)-2):
            p=self.matrix(p_blocks[i],p_blocks[i+1],p_blocks[i+2])
            p_invers=self.invers(p)
            if p_invers is None:
                continue
            c= self.matrix(c_blocks[i],c_blocks[i+1],c_blocks[i+2])
            k=self.multi(c,p_invers)
            return k , self.decrypt(k)
    def decrypt(self,k):
        k_invers =self.invers(k)
        if k_invers is None:
            raise ValueError("Key not invertible")
        nums=[ord(c) - ord('a') for c in self.ct]
        block=self.blocks(nums)
        out=[]
        for b in block:
            out.extend(self.multi3v(k_invers,b))

        return self.text(out)    
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def read_text_file(path):
    path =os.path.join(BASE_DIR,path)
    with open(path,'r',encoding='utf-8')as f:
        return f.read()
def wrap(text, width=90):
    return "\n".join(text[i:i+width] for i in range(0, len(text), width))    
    
affine_ciphertext1=read_text_file("Affine_CiphertextI.txt")    
affine_ciphertext2=read_text_file("Affine_CiphertextII.txt")  
print("Affine Ciphertext I\n")
aff1= affine(affine_ciphertext1)
key1 ,plaintext1=aff1.break_affine(affine_ciphertext1)
print("Key:",key1)
print("Plaintext:\n", plaintext1)

print("Affine Ciphertext II\n")
aff2= affine(affine_ciphertext2)
key2 ,plaintext2=aff2.break_affine(affine_ciphertext2)
print("Key:",key2)
print("Plaintext:\n", plaintext2)


hill_ciphertext1=read_text_file("Hill_CiphertextI.txt")
hill_ciphertext2=read_text_file("Hill_CiphertextII.txt")
Known_pt=read_text_file("plaintext.txt")

print("Hill Ciphertext I\n")
hill1=Hill(hill_ciphertext1)
key1,dec1=hill1.Hill_Break(Known_pt)
print("Key Matrix:\n")
for row in key1:
    print(row)
print("Dectypted text :\n",dec1)

print("Hill Ciphertext II\n")
hill2=Hill(hill_ciphertext2)
key2,dec2=hill2.Hill_Break(Known_pt)
print("Key Matrix:\n")
for row in key2:
    print(row)
print("Dectypted text :\n",dec2)








    





