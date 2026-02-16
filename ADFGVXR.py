import math

class ADFGVXR:
    """
    ----------------------------------------------------
    Cipher name: ADFGVX-R
    Description:
        The ADFGVX-R cipher is a composite cipher that combines substitution
        and transposition to securely encode messages. It first applies a
        6×6 Polybius square containing the alphabet and digits (0–9) to map
        each plaintext character into a pair of symbols chosen from the set
        {A, D, F, G, V, X}.

        After this ADFGVX substitution step, the second phase of ADFGVX-R
        encryption is applied. The resulting sequence of two-letter
        coordinates is arranged into rows and then circularly rotated based
        on a secret keyword shared by Alice and Bob.

    By:Yara Al-Mahameed 20220822
    ----------------------------------------------------
    """

    def __init__(self):
        # Construct and initialize the 6×6 Polybius substitution table.
        self.table=[
            ['1','4','7','R','E','G'],
            ['I','M','N','T','A','B'],
            ['C','D','F','H','J','K'],
            ['L','O','P','Q','S','U'],
            ['V','W','X','Y','Z','0'],
            ['2','3','5','6','8','9']
        ]
        self.my_symbols=['A','D','F','G','V','X']
        return

    def __str__(self):
        # Return the Polybius substitution table as a formatted string.
        table_str = ''
        for row in self.table:
            table_str+=' '.join(row) #I talk this line form chatqpt because i forgot how to write it 
            table_str=table_str.strip()
            table_str+='\n'
        return table_str

    def valid_key(self, key):
        # Validate the key for row rotation. A valid key must be a non-empty
        # string consisting only of alphabetic characters.
        # Lowercase letters are accepted and treated the same as uppercase.
        if len(key)==0 :
            return False
        if not (key.isalpha()):
            return False
        key=key.upper()
        return True

    def set_key(self, key):
        # Validate the received key. If valid, set it as the cipher’s key.
        # Return 1 if the key is set successfully, and -1 otherwise.
        if not self.valid_key(key):
            return -1
        self.KEY=key.upper()

        return 1

    def polybius_encrypt(self, plaintext):
        # Encrypt the received text using the Polybius substitution algorithm
    
        ciphertext = ''
        plaintext=plaintext.upper()
        self.single_to_pair={}
        for i in range(6):
            for j in range(6):
                char=self.table[i][j]
                pair=self.my_symbols[i]+self.my_symbols[j]
                self.single_to_pair[char]=pair
        for c in plaintext:
            if c in self.single_to_pair:
               ciphertext+=self.single_to_pair[c]                
        return ciphertext

    def rowrotate_encrypt(self, plaintext):
        # Encrypt the received text using the row circular rotation algorithm.
        # Use 'Q' as the padding character.
        ciphertext = ''        
        shift=[] 
        rows=len(self.KEY)
        colm=math.ceil( len(plaintext) / len(self.KEY) )  
        for char in self.KEY:
            shift_eq=( (ord(char)-ord('A'))  % colm ) #I uesd the ord function in a course Networks programing
            shift.append(shift_eq)
        pading= (rows-(len(plaintext)%rows))%rows
        plaintext+=(pading* 'Q') 
        counter=0
        array=[[0 for j in range(colm) ] for i in range(rows)]
        for c in range(colm):
            for r in range(rows):
                if counter<len(plaintext):
                    array[r][c]=plaintext[counter]
                    counter+=1
        for i in range(rows):
            temp=[]
            for j in range(colm):
                index=(j+shift[i])%colm
                temp.append(array[i][index])
            array[i]=temp
        '''
        for i in range(rows):
            shifting=shift[i]
            array[i]=array[i][shifting :]+array[i][ : shifting] # I checked the code and its formatting method using  chatgpt
        '''
        for c in range(colm):
            for r in range(rows):
                ciphertext+=array[r][c]
        return ciphertext
    def encrypt(self, plaintext):
        # Encrypt the received text using the full ADFGVX-R encryption process.
        ciphertext = ''
        poly=self.polybius_encrypt(plaintext)

        ciphertext=self.rowrotate_encrypt(poly)

        return ciphertext

    def polybius_decrypt(self, ciphertext):
        # Decrypt the received text using the Polybius substitution algorithm.
        plaintext = ''
        #ciphertext=ciphertext.upper()
        pair_to_single={}
        for i in range(6):
            for j in range(6):
                char=self.table[i][j]
                pair=self.my_symbols[i]+self.my_symbols[j]
                pair_to_single[pair]=char
        for p in range(0,len(ciphertext)-1,2):
            pair=ciphertext[p]+ciphertext[p+1]
            if pair in pair_to_single:
                plaintext+=pair_to_single[pair]      
        return plaintext

    def rowrotate_decrypt(self, ciphertext):
        # Decrypt the received text using the row circular rotation algorithm.
        if len(ciphertext)==0:
            return " "
        plaintext = ''   
               
        shift=[] 
        rows=len(self.KEY)
        colm=math.ceil( len(ciphertext) / rows )  
        for char in self.KEY:
            shift_eq=( (ord(char)-ord('A'))  % colm ) #I uesd the ord function in a course Networks programing
            shift.append(shift_eq)
        counter=0
        array=[['' for j in range(colm) ] for i in range(rows)]
        for c in range(colm):
            for r in range(rows):
                if counter<len(ciphertext):
                    array[r][c]=ciphertext[counter]
                    counter+=1
        for i in range(rows):
            temp=[]
            for j in range(colm):
                index=(j-shift[i])%colm
                temp.append(array[i][index])
            array[i]=temp
        '''
        for i in range(rows):
            shifting=shift[i]
            if shifting!=0:
                array[i]=array[i][ -shifting :]+array[i][ : -shifting] # I checked the code and its formatting method using  chatgpt
        '''
        for c in range(colm):
            for r in range(rows):
                if array[r][c]!='':
                    plaintext+=array[r][c]
               
        # print(plaintext)
        return plaintext.rstrip('Q')

    def decrypt(self, ciphertext):
        # Decrypt the received text using the full ADFGVX-R decryption process.
        plaintext = ''

        rowrotate=self.rowrotate_decrypt(ciphertext)
        plaintext=self.polybius_decrypt(rowrotate)

        return plaintext