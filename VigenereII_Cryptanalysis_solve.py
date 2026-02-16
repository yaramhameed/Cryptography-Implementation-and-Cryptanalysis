import re
import math
from functools import reduce
from collections import Counter

ENGLISH_FREQ = [0.08167,0.01492,0.02782, 0.04253, 0.12702,0.02228, 0.02015,
                0.06094, 0.06966, 0.00153, 0.00772, 0.04025, 0.02406, 0.06749,
                0.07507, 0.01929, 0.00095, 0.05987, 0.06327, 0.09056, 0.02758,
                0.00978, 0.0236, 0.0015, 0.01974, 0.00074]

class VigenereII_Cryptanalysis:
    """
    ----------------------------------------------------
    Cipher name: VigenereII_Cryptanalysis
    Description: This class breaks the Vigenere II cipher, which uses a word as a running key.
	The class includes several methods to attack the cipher, including:
	Kasiski examination and the Friedman test to estimate the key length
	A Chi-squared method to measure how closely a potential plaintext corresponds to the English character frequencies
	Beside to basic function such as valid_key, decrypt,and decrypt_file
    By:Yara Al-Mahameed / 20220822
    ----------------------------------------------------
    """

    def __init__(self):
        """
		This function defines the base of the Vigenere cipher, which is "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		and constructs vigenere's table, which is 26 x 26. 
		"""
        self.BASE="ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        self.table=[]
        for i in range(len(self.BASE)):
            self.row=[]
            for j in range(len(self.BASE)):
                self.row.append(self.BASE[(i+j)%26])
            self.table.append(self.row)    
        
        return

    def __str__(self):
        """
		This function returns vigenere's table as a string, maintaining the table structure within the string
		"""
        table_str=''
        for i in self.table:
            table_str+= ' '.join(i) +'\n'
        return table_str

    def valid_key(self, key):
        """
		This function checks if the content of the key is composed of characters from the cipher base 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'. 
		Repetition of characters is allowed.
		"""
        for i in key:
            if i in self.BASE:
                continue
            else:
                return False
        return True

    def vigenereII_decrypt(self,ciphertext,key):
        plaintext = ''
        """
		This function decrypts the received ciphertext using the received key. 
		The decrypted plaintext is returned.
		"""
        if not self.valid_key(key):
            return plaintext
        n_key=[]
        while len(n_key) !=len(ciphertext):
            for j in key:
                n_key.append(j)
                if len(n_key)==len(ciphertext):
                    break
        for i in n_key:
            count=0
            for j in self.BASE:
                if i!= j:
                    Count+=1
                else:
                    break
            plain=self.table[count]    
            for c in range(ciphertext):
                pcount=0
                for p in range(plain):
                    if plain[p]!=ciphertext[c]:
                        pcount+=1
                    else:
                        break    
                pcount=pcount%26    
                plaintext+=self.BASE[pcount]
                                  
        return plaintext

    def vigenereII_decrypt_file(self,input_path, output_path, key):
        """
		This function decrypts the received ciphertext stored in input_path using the received key.  
		The decrypted plaintext is written in output_path.
		"""
        if not self.valid_key(key):
            return plaintext
        
        plaintext=''
        file = open(input_path, "r")   # r = read
        ciphertext = file.read()
        file.close()

        n_key=[]
        while len(n_key) !=len(ciphertext):
            for j in key:
                n_key.append(j)
                if len(n_key)==len(ciphertext):
                    break
        for i in n_key:
            count=0
            for j in self.BASE:
                if i!= j:
                    Count+=1
                else:
                    break
            plain=self.table[count]    
            for c in range(ciphertext):
                pcount=0
                for p in range(plain):
                    if plain[p]!=ciphertext[c]:
                        pcount+=1
                    else:
                        break   
                pcount=pcount%26     
                plaintext+=self.BASE[count]
        with open(output_path, "w") as file:
            file.write(plaintext)    
        return
    
    @staticmethod
    def Kasiski_test(ciphertext):
        """
		This function calculates the key length using the Kasiski test.
		The function looks for repeated patterns with a minimum length of 3 and a maximum length of 5.
		The function assumes the maximum key length is 26.
		"""
        key_size =0  
        arr=[]
        for dist in range(3,6):
            for i in range(len(ciphertext)-dist):
                same=ciphertext[i:i+dist]
                for j in range(i+1,len(ciphertext)-dist):
                    if ciphertext[j:j+dist]==same:
                        arr.append(j-i)
        if not arr:
            return 0
        key_size=arr[0]
        for d in arr[1:]:
            key_size=math.gcd(key_size,d)                
        return key_size
    
    @staticmethod
    def friedman_test(ciphertext):
        """
		This function calculates the key length using the Friedman test.
		"""
        key_size =0
        freq={}
        for letter in "abcdefghijklmnopqrstuvwxyz":
          freq[letter] = 0
        for i in ciphertext:
            freq[i]+=1
        n=len(ciphertext)    
        I=1/(n * (n-1) )    
        
        sum=0
        for val in freq.values:
            sum=val*(val-1)
        I=I*sum    
        key_size= (0.0265*n) / (0.065-I) + n* (I-0.0385)



        return key_size
    
    @staticmethod
    def chisquared_test(ciphertext):
        """
		This function calculates the chisquared for the received text.
		The function uses known english frequencies for calculations, which is defined by ENGLISH_FREQ (defined above)
		"""
        x2 =0 
        freq={}
        freq = {}
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
          freq[letter] = 0
        for i in ciphertext:
            freq[i]+=1
        N=len(ciphertext)       
        for j in freq:
            Ci= freq[j]
            Ei= ENGLISH_FREQ[j] * N
            x2+= (Ci-Ei) ** 2 / Ei 

        return x2
    
    @staticmethod
    def retrieve_key(ciphertext,key_size,self):
        """
		This function recovers the Vigenere cipher key of a given length by splitting the ciphertext into baskets and
		using chi-squared frequency analysis on each basket to determine the most likely shift for each key character. 
		The function analyzes each basket to compute one key character per basket. 
		The final key is formed by concatenating all the characters found from the individual baskets
		"""
        key_string =""
        for i in range(key_size):
            basket=ciphertext[i::key_size]
            best_shift=0
            best_score=float("inf")
            for shift in range(26):
                dec=''
                for ch in basket:
                    dec+=chr(ord(ch)-ord('a')-shift)%26 +ord('a')
                score=VigenereII_Cryptanalysis.chisquared_test()  
                if score<best_score:
                    best_score=score
                    best_shift=shift
            key_size=chr(best_shift+ord('a'))        

        return key_string
        
   